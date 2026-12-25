using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Kestrel on loopback, because the server log of an escaped exception exists
// only on a real server, captured by a raw provider with no filtering.
public sealed class ExceptionLogContainmentTests
{
    private const string MiddlewareCategory =
        "Microsoft.AspNetCore.Diagnostics.ExceptionHandlerMiddleware";
    private const string KestrelCategory =
        "Microsoft.AspNetCore.Server.Kestrel";
    private const string TasselliCategory =
        "Tasselli.Kernel.AspNetCore.TasselliExceptionHandler";

    [Fact]
    public async Task FullLoggingLeaksBothPathsThroughAspNetCoreAndKestrel()
    {
        using var logs = new CaptureLogs();
        await using (
            WebApplication app = await StartAsync(
                logs,
                TasselliExceptionLogging.Full
            )
        )
        {
            await SendAsync(app, "/started");
            await SendAsync(app, "/broken");
            await app.StopAsync();
        }

        Assert.Contains(logs.Entries, entry =>
            entry is { Category: MiddlewareCategory, EventId: 1 }
            && entry.Text.Contains(
                "secret-original-detail",
                StringComparison.Ordinal
            )
            && entry.Text.Contains(
                "secret-inner-detail",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(logs.Entries, entry =>
            entry is { Category: MiddlewareCategory, EventId: 3 }
            && entry.Text.Contains(
                "secret-handler-detail",
                StringComparison.Ordinal
            )
        );
        Assert.Equal(
            2,
            logs.Entries.Count(entry =>
                entry is { Category: KestrelCategory, EventId: 13 }
                && entry.Text.Contains(
                    "secret-original-detail",
                    StringComparison.Ordinal
                )
            )
        );
    }

    [Fact]
    public async Task RedactedLoggingKeepsEveryMessageOutOfBothPaths()
    {
        using var logs = new CaptureLogs();
        await using (
            WebApplication app = await StartAsync(
                logs,
                TasselliExceptionLogging.Redacted
            )
        )
        {
            await SendAsync(app, "/started");
            await SendAsync(app, "/broken");
            await app.StopAsync();
        }

        Assert.DoesNotContain(logs.Entries, entry =>
            entry.Text.Contains("secret-", StringComparison.Ordinal)
        );
        Assert.DoesNotContain(logs.Entries, entry =>
            entry.Category is MiddlewareCategory or KestrelCategory
            && entry.Level >= LogLevel.Error
        );
        LogEntry aborted = Assert.Single(logs.Entries, entry =>
            entry.Category == TasselliCategory
            && entry.Text.Contains(
                "after the response started",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(
            "System.InvalidOperationException, System.FormatException in trace",
            aborted.Text,
            StringComparison.Ordinal
        );
        LogEntry failed = Assert.Single(logs.Entries, entry =>
            entry.Category == TasselliCategory
            && entry.Text.Contains(
                "Exception handler failed",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(
            "System.InvalidOperationException in trace",
            failed.Text,
            StringComparison.Ordinal
        );
        LogEntry original = Assert.Single(logs.Entries, entry =>
            entry.Category == TasselliCategory
            && entry.Text.StartsWith(
                "Unhandled exception",
                StringComparison.Ordinal
            )
            && !entry.Text.Contains(
                "after the response started",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(
            typeof(BrokenClientErrorException).FullName
                + ", System.FormatException in trace",
            original.Text,
            StringComparison.Ordinal
        );
        Assert.All([aborted, failed, original], entry =>
            Assert.Null(entry.Exception)
        );
    }

    [Fact]
    public async Task NoLoggingLogsNothingForBothPaths()
    {
        using var logs = new CaptureLogs();
        await using (
            WebApplication app = await StartAsync(
                logs,
                TasselliExceptionLogging.None
            )
        )
        {
            await SendAsync(app, "/started");
            await SendAsync(app, "/broken");
            await app.StopAsync();
        }

        Assert.DoesNotContain(logs.Entries, entry =>
            entry.Text.Contains("secret-", StringComparison.Ordinal)
            || entry.Exception is not null
            || entry.Category == TasselliCategory
        );
    }

    [Fact]
    public async Task EveryModeAbortsAStartedResponseAndAnswersAHandlerFailureWithAnEmpty500()
    {
        using var logs = new CaptureLogs();
        var answers = new List<string>();
        foreach (
            TasselliExceptionLogging logging in new[]
            {
                TasselliExceptionLogging.Full,
                TasselliExceptionLogging.Redacted,
                TasselliExceptionLogging.None,
            }
        )
        {
            await using WebApplication app = await StartAsync(logs, logging);
            answers.Add(
                await SendAsync(app, "/started")
                    + " | "
                    + await SendAsync(app, "/broken")
            );
        }

        // Kestrel writes the Full 500 itself; the contained one keeps the
        // cache headers the ASP.NET Core middleware adds to its responses.
        Assert.Equal(
            [
                "aborted | 500  0 ",
                "aborted | 500 no-store, no-cache 0 ",
                "aborted | 500 no-store, no-cache 0 ",
            ],
            answers
        );
    }

    [Fact]
    public async Task ClientAbortAfterTheResponseStartedStaysWithAspNetCore()
    {
        using var logs = new CaptureLogs();
        await using (
            WebApplication app = await StartAsync(
                logs,
                TasselliExceptionLogging.Redacted
            )
        )
        {
            await SendAsync(app, "/client-abort");
            await app.StopAsync();
        }

        Assert.Contains(logs.Entries, entry =>
            entry
                is {
                    Category: MiddlewareCategory,
                    EventId: 4,
                    Level: LogLevel.Debug
                }
        );
        Assert.DoesNotContain(logs.Entries, entry =>
            entry.Category == TasselliCategory || entry.Level >= LogLevel.Error
        );
    }

    // The server can report the loss of a connection to the read of the body
    // before it cancels RequestAborted. The three routes keep that order. Null
    // is the overload without options.
    [Theory]
    [InlineData(null)]
    [InlineData(TasselliExceptionLogging.Full)]
    [InlineData(TasselliExceptionLogging.Redacted)]
    [InlineData(TasselliExceptionLogging.None)]
    public async Task AConnectionLostBeforeTheAbortIsAClientAbort(
        TasselliExceptionLogging? logging
    )
    {
        using var logs = new CaptureLogs();
        await using (WebApplication app = await StartAsync(logs, logging))
        {
            Assert.Equal("499  0 ", await SendAsync(app, "/reset"));
            Assert.Equal("499  0 ", await SendAsync(app, "/http2-reset"));
            await SendAsync(app, "/started-reset");
            await app.StopAsync();
        }

        Assert.Equal(
            3,
            logs.Entries.Count(entry =>
                entry
                    is {
                        Category: MiddlewareCategory,
                        EventId: 4,
                        Level: LogLevel.Debug
                    }
            )
        );
        Assert.DoesNotContain(logs.Entries, entry =>
            entry.Category == TasselliCategory || entry.Level >= LogLevel.Error
        );
    }

    [Fact]
    public async Task AResetWithoutAnAbortStaysAnError()
    {
        using var logs = new CaptureLogs();
        await using (
            WebApplication app = await StartAsync(
                logs,
                TasselliExceptionLogging.Redacted
            )
        )
        {
            Assert.StartsWith(
                "500 ",
                await SendAsync(app, "/reset-elsewhere"),
                StringComparison.Ordinal
            );
            await app.StopAsync();
        }

        LogEntry error = Assert.Single(logs.Entries, entry =>
            entry.Level >= LogLevel.Error
        );
        Assert.Equal(TasselliCategory, error.Category);
        Assert.StartsWith(
            "Unhandled exception " + typeof(ConnectionResetException).FullName,
            error.Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ContainedPathsRecordTheErrorTypeWithoutTheMessage()
    {
        using var logs = new CaptureLogs();
        foreach (
            TasselliExceptionLogging logging in new[]
            {
                TasselliExceptionLogging.Redacted,
                TasselliExceptionLogging.None,
            }
        )
        {
            var signals =
                new ConcurrentDictionary<
                    string,
                    (MetricsTags Tags, Activity Activity)
                >();
            await using (
                WebApplication app = await StartAsync(logs, logging, pipeline =>
                    pipeline.Use(
                        (context, next) =>
                        {
                            var tags = new MetricsTags();
                            var activity = new Activity("test-request");
                            context.Features.Set<IHttpMetricsTagsFeature>(tags);
                            context.Features.Set<IHttpActivityFeature>(
                                new ActivityFeature(activity)
                            );
                            signals[context.Request.Path.Value!] = (
                                tags,
                                activity
                            );
                            return next(context);
                        }
                    )
                )
            )
            {
                await SendAsync(app, "/started");
                await SendAsync(app, "/broken");
                await app.StopAsync();
            }

            foreach (
                (string path, string type) in new[]
                {
                    ("/started", typeof(InvalidOperationException).FullName!),
                    ("/broken", typeof(BrokenClientErrorException).FullName!),
                }
            )
            {
                (MetricsTags tags, Activity activity) = signals[path];
                Assert.Equal(
                    [new KeyValuePair<string, object?>("error.type", type)],
                    tags.Tags
                );
                Assert.Equal(ActivityStatusCode.Error, activity.Status);
                Assert.Null(activity.StatusDescription);
                Assert.Equal(type, activity.GetTagItem("error.type"));
                Assert.DoesNotContain(activity.TagObjects, tag =>
                    tag.Value?.ToString()
                        ?.Contains("secret-", StringComparison.Ordinal) == true
                );
            }
        }
    }

    private static async Task<WebApplication> StartAsync(
        CaptureLogs logs,
        TasselliExceptionLogging? logging,
        Action<WebApplication>? before = null
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = Environments.Production,
            }
        );
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder
            .Logging.ClearProviders()
            .SetMinimumLevel(LogLevel.Trace)
            .AddProvider(logs);
        WebApplication app = builder.Build();
        before?.Invoke(app);
        if (logging is { } mode)
        {
            app.UseTasselliExceptionHandler(
                new TasselliExceptionHandlerOptions { Logging = mode }
            );
        }
        else
        {
            app.UseTasselliExceptionHandler();
        }
        app.MapGet("/started", async Task (HttpContext context) =>
        {
            await context.Response.WriteAsync("partial");
            await context.Response.Body.FlushAsync();
            throw new InvalidOperationException(
                "secret-original-detail",
                new FormatException("secret-inner-detail")
            );
        });
        app.MapGet("/broken", string () =>
            throw new BrokenClientErrorException()
        );
        app.MapGet("/client-abort", async Task (HttpContext context) =>
        {
            await context.Response.WriteAsync("partial");
            await context.Response.Body.FlushAsync();
            context.Abort();
            throw new OperationCanceledException(context.RequestAborted);
        });
        app.MapGet("/reset", Task (HttpContext context) =>
            throw ResetBeforeAbort(context)
        );
        // The exception of Kestrel for a connection lost over HTTP/2.
        app.MapGet("/http2-reset", Task (HttpContext context) =>
            throw new IOException(
                "secret-original-detail",
                new ConnectionAbortedException(
                    "secret-inner-detail",
                    ResetBeforeAbort(context)
                )
            )
        );
        app.MapGet("/started-reset", async Task (HttpContext context) =>
        {
            await context.Response.WriteAsync("partial");
            await context.Response.Body.FlushAsync();
            throw ResetBeforeAbort(context);
        });
        app.MapGet("/reset-elsewhere", Task () =>
            throw new ConnectionResetException("secret-original-detail")
        );
        await app.StartAsync();
        return app;
    }

    private static ConnectionResetException ResetBeforeAbort(
        HttpContext context
    )
    {
        var abort = new CancellationTokenSource();
        context.Response.RegisterForDispose(abort);
        context.RequestAborted = abort.Token;
        abort.CancelAfter(TimeSpan.FromMilliseconds(50));
        return new ConnectionResetException("secret-original-detail");
    }

    // Status, Cache-Control, Content-Length and body, or "aborted" when the
    // client could not read a complete response.
    private static async Task<string> SendAsync(WebApplication app, string path)
    {
        using var client = new HttpClient();
        try
        {
            using HttpResponseMessage response = await client.GetAsync(
                new Uri(app.Urls.Single() + path)
            );
            string body = await response.Content.ReadAsStringAsync();
            return string.Join(
                ' ',
                ((int)response.StatusCode).ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                response.Headers.CacheControl?.ToString(),
                response.Content.Headers.ContentLength?.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                body
            );
        }
        catch (HttpRequestException)
        {
            return "aborted";
        }
    }

    private sealed record LogEntry(
        string Category,
        int EventId,
        LogLevel Level,
        string Text,
        Exception? Exception
    );

    private sealed class MetricsTags : IHttpMetricsTagsFeature
    {
        public ICollection<KeyValuePair<string, object?>> Tags { get; } = [];

        public bool MetricsDisabled { get; set; }
    }

    private sealed class ActivityFeature(Activity activity)
        : IHttpActivityFeature
    {
        public Activity Activity { get; set; } = activity;
    }

    private sealed class BrokenClientErrorException()
        : Exception(
            "secret-original-detail",
            new FormatException("secret-inner-detail")
        ),
            IClientErrorException
    {
        public Error? ClientError =>
            throw new InvalidOperationException("secret-handler-detail");
    }

    // Text holds the rendered message, every state value and the exception
    // ToString, so a message anywhere in the entry is visible to the asserts.
    private sealed class CaptureLogs : ILoggerProvider
    {
        private readonly ConcurrentQueue<LogEntry> _entries = new();

        public IReadOnlyCollection<LogEntry> Entries => _entries;

        public ILogger CreateLogger(string categoryName) =>
            new Logger(categoryName, _entries);

        public void Dispose() { }

        private sealed class Logger(
            string category,
            ConcurrentQueue<LogEntry> entries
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
                IEnumerable<string> values = state
                    is IEnumerable<KeyValuePair<string, object?>> pairs
                    ? pairs.Select(pair => pair.Key + "=" + pair.Value)
                    : [state?.ToString() ?? string.Empty];
                string text = string.Join(
                    '\n',
                    [
                        formatter(state, exception),
                        .. values,
                        exception?.ToString() ?? string.Empty,
                    ]
                );
                entries.Enqueue(
                    new LogEntry(
                        category,
                        eventId.Id,
                        logLevel,
                        text,
                        exception
                    )
                );
            }
        }
    }
}
