using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

// Queued mail that waits for a person, sent by the Graph transport with a token
// source that a test tells what to answer.
public sealed class MailOutboxHoldTests
{
    private const string Held =
        "Held; attempt=kept; failure=AuthenticationRequired";

    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);

    [Fact]
    public async Task AHeldMailWaitsOnItsLastAttemptAndLeavesOnceAfterAReconnection()
    {
        await using Bench bench = await Bench.StartAsync(options =>
            options.MaxAttempts = 1
        );
        await bench.QueueAsync();
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            await bench.DispatchAsync();
            MailOutboxRecord row = await bench.RowAsync();
            Assert.Equal(MailOutboxState.Pending, row.State);
            Assert.Equal(0, row.Attempts);
            Assert.Equal(0, row.UnknownAttempts);
            Assert.Equal(Held, row.LastError);
            Assert.Equal(MailFailure.AuthenticationRequired, row.LastFailure);
            Assert.Equal(
                bench.Clock.Now.Add(Interval).UtcTicks,
                row.DueUtcTicks
            );
            Assert.Equal(attempt, bench.Tokens.Asked);
            bench.Clock.Now = bench.Clock.Now.Add(Interval);
        }
        MailDeliveryLogRecord first = Assert.Single(await bench.LogAsync());
        Assert.Equal(MailDeliveryStatus.Failed, first.Status);
        Assert.Equal(Held, first.Error);
        Assert.Equal(MailTransportNames.Graph, first.Transport);
        Assert.Single(bench.Lines.Warnings);
        Assert.Equal(0, bench.Sent);

        bench.Tokens.Failure = null;
        await bench.DispatchAsync();
        Assert.Equal(MailOutboxState.Accepted, (await bench.RowAsync()).State);
        Assert.Equal(1, bench.Sent);
        Assert.Equal(
            [MailDeliveryStatus.Failed, MailDeliveryStatus.Accepted],
            (await bench.LogAsync()).Select(row => row.Status)
        );
    }

    [Fact]
    public async Task AMailWhoseWaitIsOverFailsAndLosesItsPayload()
    {
        await using Bench bench = await Bench.StartAsync(options =>
            options.MaxAttempts = 1
        );
        await bench.QueueAsync();
        await bench.DispatchAsync();
        bench.Tokens.Failure = Ended(hold: false);
        bench.Clock.Now = bench.Clock.Now.Add(Interval);
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Null(row.Payload);
        Assert.Null(row.RenderedPayload);
        Assert.Equal(
            [Held, "AuthenticationRequired; failure=AuthenticationRequired"],
            (await bench.LogAsync()).Select(entry => entry.Error)
        );
        Assert.Equal(0, bench.Sent);
    }

    [Fact]
    public async Task AHoldWaitsFifteenMinutesHoweverManyAttemptsAreSpent()
    {
        await using Bench bench = await Bench.StartAsync(options =>
            options.BackOffBase = TimeSpan.FromMinutes(20)
        );
        await bench.QueueAsync();
        await using (MailOutboxContext context = bench.Open())
        {
            await context
                .Set<MailOutboxRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Attempts, 5)
                );
        }
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(5, row.Attempts);
        Assert.Equal(bench.Clock.Now.Add(Interval).UtcTicks, row.DueUtcTicks);
    }

    [Fact]
    public async Task AClaimGivenBackBetweenTwoHoldsWritesNoSecondLogRow()
    {
        await using Bench bench = await Bench.StartAsync();
        await bench.QueueAsync(file: true);
        await bench.DispatchAsync();
        bench.Clock.Now = bench.Clock.Now.Add(Interval);
        await bench.StopWhilePreparingAsync();
        MailOutboxRecord released = await bench.RowAsync();
        Assert.Equal(MailOutboxState.Pending, released.State);
        Assert.Equal(0, released.Attempts);
        Assert.Equal(1, bench.Tokens.Asked);

        await bench.DispatchAsync();
        Assert.Equal(2, bench.Tokens.Asked);
        Assert.Single(await bench.LogAsync());
        Assert.Single(bench.Lines.Warnings);
    }

    [Fact]
    public async Task AClaimGivenBackAfterAnOrdinaryFailureClearsTheLastError()
    {
        await using Bench bench = await Bench.StartAsync();
        bench.Tokens.Failure = new(MailFailure.Unavailable);
        await bench.QueueAsync(file: true);
        await bench.DispatchAsync();
        Assert.NotNull((await bench.RowAsync()).LastError);
        bench.Clock.Now = bench.Clock.Now.AddHours(1);
        await bench.StopWhilePreparingAsync();
        Assert.Null((await bench.RowAsync()).LastError);
    }

    [Fact]
    public async Task AHoldAfterAnotherFailureIsLoggedAgain()
    {
        await using Bench bench = await Bench.StartAsync();
        await bench.QueueAsync();
        await bench.DispatchAsync();
        bench.Tokens.Failure = new(MailFailure.Unavailable);
        bench.Clock.Now = bench.Clock.Now.AddHours(1);
        await bench.DispatchAsync();
        Assert.Equal(1, (await bench.RowAsync()).Attempts);
        bench.Tokens.Failure = Ended(hold: true);
        bench.Clock.Now = bench.Clock.Now.AddHours(1);
        await bench.DispatchAsync();
        Assert.Equal(1, (await bench.RowAsync()).Attempts);
        Assert.Equal(
            [Held, "Unavailable; failure=Unavailable", Held],
            (await bench.LogAsync()).Select(row => row.Error)
        );
    }

    [Fact]
    public async Task AClassifierOfTheHostThatIgnoresHoldSpendsAttemptsAsBefore()
    {
        await using Bench bench = await Bench.StartAsync(
            options => options.MaxAttempts = 2,
            new Own(new(MailRetryDecision.Retry, "Own"))
        );
        await bench.QueueAsync();
        await bench.DispatchAsync();
        Assert.Equal(1, (await bench.RowAsync()).Attempts);
        bench.Clock.Now = bench.Clock.Now.AddHours(1);
        await bench.DispatchAsync();
        Assert.Equal(MailOutboxState.Failed, (await bench.RowAsync()).State);
        Assert.Equal(
            [
                "Own; failure=AuthenticationRequired",
                "Own; failure=AuthenticationRequired",
            ],
            (await bench.LogAsync()).Select(row => row.Error)
        );
        Assert.Equal(2, bench.Lines.Warnings.Count());
    }

    [Theory]
    [InlineData(null, 30)]
    [InlineData(0, 30)]
    [InlineData(7, 7)]
    [InlineData(7200, 3600)]
    public async Task AVerdictThatSpendsNothingNeverRunsWithoutAPause(
        int? retryAfter,
        int seconds
    )
    {
        await using Bench bench = await Bench.StartAsync(
            classifier: new Own(
                new(
                    MailRetryDecision.Retry,
                    "Own",
                    retryAfter is { } after ? TimeSpan.FromSeconds(after) : null
                )
                {
                    SpendsAttempt = false,
                }
            )
        );
        await bench.QueueAsync();
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(0, row.Attempts);
        Assert.Equal(
            bench.Clock.Now.AddSeconds(seconds).UtcTicks,
            row.DueUtcTicks
        );
    }

    [Fact]
    public async Task AnUnknownOutcomeSpendsItsAttemptWhateverTheVerdictSays()
    {
        await using Bench bench = await Bench.StartAsync(
            classifier: new Own(
                new(MailRetryDecision.Retry, "Own") { SpendsAttempt = false }
            )
        );
        // Graph took the mail and then failed.
        bench.Tokens.Failure = null;
        bench.Status = 500;
        await bench.QueueAsync();
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(MailOutboxState.UnknownOutcome, row.State);
        Assert.Equal(1, row.Attempts);
        Assert.Equal("Own; failure=UnknownOutcome; status=500", row.LastError);
    }

    [Fact]
    public async Task ALargeMailOfASmallMailboxFailsAtOnceAlsoWhenItsConsentEnded()
    {
        await using Bench bench = await Bench.StartAsync();
        bench.Tokens.Large = false;
        await bench.QueueAsync(large: true);
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal(MailFailure.MessageTooLarge, row.LastFailure);
        Assert.Equal(1, row.Attempts);
        Assert.Equal(0, bench.Tokens.Asked);
        Assert.Equal(0, bench.Sent);
    }

    [Fact]
    public void TheDefaultClassifierHoldsEveryFailureButAnUnknownOutcome()
    {
        var classifier = new DefaultMailFailureClassifier(new());
        var item = new MailOutboxEntry(
            Guid.NewGuid(),
            "qa",
            "welcome",
            "ada@example.test",
            null,
            "mailbox",
            "m@mail.test",
            MailOutboxState.Submitting,
            1,
            null,
            null,
            MailOutboxFixture.Start
        );
        foreach (MailFailure failure in Enum.GetValues<MailFailure>())
        {
            MailFailureVerdict verdict = classifier.Classify(
                new(
                    item,
                    1,
                    MailFailureStage.Submit,
                    new MailSubmissionException(failure, TimeSpan.FromHours(1))
                    {
                        Hold = true,
                    },
                    true
                )
            );
            if (failure == MailFailure.UnknownOutcome)
            {
                Assert.Equal(MailRetryDecision.Unknown, verdict.Decision);
                Assert.True(verdict.SpendsAttempt);
                continue;
            }
            Assert.Equal(
                new(MailRetryDecision.Retry, "Held", Interval)
                {
                    SpendsAttempt = false,
                },
                verdict
            );
        }
    }

    private static MailSubmissionException Ended(bool hold) =>
        new(MailFailure.AuthenticationRequired) { Hold = hold };

    private sealed class Bench : IAsyncDisposable
    {
        private readonly MailOutboxFixture _fixture = new();
        private readonly Files _files = new();
        private WebApplication? _server;
        private ServiceProvider? _provider;
        private int _sent;

        public TestClock Clock => _fixture.Clock;
        public Tokens Tokens { get; private set; } = null!;
        public LogLines Lines { get; } = new();
        public int Sent => _sent;
        public int Status { get; set; } = 202;

        public static async Task<Bench> StartAsync(
            Action<MailOutboxOptions>? configure = null,
            IMailFailureClassifier? classifier = null
        )
        {
            var bench = new Bench();
            await bench._fixture.InitializeAsync();
            await bench._fixture.SeedTemplatesAsync();
            bench.Tokens = new(bench.Clock) { Failure = Ended(hold: true) };
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            bench._server = builder.Build();
            bench._server.MapFallback(context =>
            {
                Interlocked.Increment(ref bench._sent);
                context.Response.StatusCode = bench.Status;
                return Task.CompletedTask;
            });
            await bench._server.StartAsync();
            var root = new Uri(bench._server.Urls.Single() + "/v1.0/");
            bench._provider = bench._fixture.Services(
                new RecordingTransport(),
                configure,
                services =>
                {
                    services.AddLogging(logging =>
                        logging.AddProvider(bench.Lines)
                    );
                    services.AddSingleton<IMailConnectionAuthority, Host>();
                    services.AddSingleton<IMailAccessTokenSource>(bench.Tokens);
                    services.AddSingleton<IMailAttachmentSource>(bench._files);
                    services.AddTasselliGraphMail(options =>
                    {
                        options.ServiceRoot = root;
                        options.AllowUnencryptedLoopback = true;
                        options.LargeMessages = true;
                    });
                    if (classifier is not null)
                    {
                        services.AddSingleton(classifier);
                    }
                }
            );
            return bench;
        }

        public MailOutboxContext Open() => _fixture.CreateDbContext();

        public async Task QueueAsync(bool file = false, bool large = false)
        {
            MailOutboxItem item = MailOutboxFixture.Item() with
            {
                Sender = "mailbox",
            };
            if (file)
            {
                item = item with
                {
                    Attachments =
                    [
                        MailAttachment.FromReference(
                            "a.csv",
                            "text/csv",
                            _files.Reference
                        ),
                    ],
                };
            }
            if (large)
            {
                byte[] bytes = new byte[2_500_000];
                "%PDF-1.7\n"u8.CopyTo(bytes);
                item = item with
                {
                    Attachments =
                    [
                        MailAttachment.FromContent(
                            "l.pdf",
                            "application/pdf",
                            [.. bytes]
                        ),
                    ],
                };
            }
            await _provider!
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(item);
        }

        public async Task DispatchAsync(CancellationToken stop = default) =>
            Assert.Equal(
                1,
                await _provider!
                    .GetRequiredService<
                        MailOutboxDispatcher<MailOutboxContext>
                    >()
                    .DispatchOnceAsync(stop)
            );

        // The host stops while the file is read, so the claim is given back.
        public async Task StopWhilePreparingAsync()
        {
            using var stop = new CancellationTokenSource();
            _files.OnOpen = stop.Cancel;
            await DispatchAsync(stop.Token);
            _files.OnOpen = null;
        }

        public async Task<MailOutboxRecord> RowAsync()
        {
            await using MailOutboxContext context = Open();
            return await context.Set<MailOutboxRecord>().SingleAsync();
        }

        public async Task<List<MailDeliveryLogRecord>> LogAsync()
        {
            await using MailOutboxContext context = Open();
            return await context
                .Set<MailDeliveryLogRecord>()
                .OrderBy(row => row.AttemptedUtcTicks)
                .ToListAsync();
        }

        public async ValueTask DisposeAsync()
        {
            if (_provider is not null)
            {
                await _provider.DisposeAsync();
            }
            if (_server is not null)
            {
                await _server.DisposeAsync();
            }
            await _fixture.DisposeAsync();
            Lines.Dispose();
        }
    }

    private sealed class Own(MailFailureVerdict verdict)
        : IMailFailureClassifier
    {
        public MailFailureVerdict Classify(MailFailureContext context) =>
            verdict;
    }

    private sealed class Files : IMailAttachmentSource
    {
        private readonly byte[] _bytes = [.. "a,b\n1,2\n"u8];

        public Action? OnOpen { get; set; }

        public MailAttachmentReference Reference =>
            new(
                "files",
                "a",
                "1",
                _bytes.Length,
                Convert.ToHexStringLower(SHA256.HashData(_bytes))
            );

        public Task<Stream?> OpenAsync(
            MailAttachmentRequest request,
            CancellationToken cancellationToken
        )
        {
            OnOpen?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult<Stream?>(new MemoryStream(_bytes));
        }
    }

    private sealed class Tokens(TimeProvider clock) : IMailAccessTokenSource
    {
        public MailSubmissionException? Failure { get; set; }
        public bool? Large { get; set; }
        public int Asked { get; private set; }

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        )
        {
            Asked++;
            return Failure is not null
                ? throw Failure
                : Task.FromResult(
                    new MailAccessToken(
                        connection.Id,
                        connection.DatabaseIndex,
                        connection.Revision,
                        audience,
                        clock.GetUtcNow().AddHours(1),
                        "fixture-token"
                    )
                );
        }

        public Task<bool?> AllowsLargeMessagesAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) => Task.FromResult(Large);
    }

    private sealed class Host : IMailConnectionAuthority
    {
        public Task<MailConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            MailCapability capability,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<MailConnection?>(
                new(
                    connectionId,
                    1,
                    MailProvider.MicrosoftGraph,
                    MailboxOwnership.User,
                    MailAuthentication.DelegatedOAuth,
                    "noreply@app.test",
                    MailCapability.Send,
                    ["noreply@app.test"]
                )
            );

        public Task EnsureCurrentAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class LogLines : ILoggerProvider, ILogger
    {
        private readonly ConcurrentQueue<(LogLevel Level, string Text)> _lines =
            new();

        public IEnumerable<string> Warnings =>
            _lines
                .Where(line =>
                    line.Level >= LogLevel.Warning
                    && line.Text.StartsWith(
                        "Mail outbox item",
                        StringComparison.Ordinal
                    )
                )
                .Select(line => line.Text);

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => _lines.Enqueue((logLevel, formatter(state, exception)));

        public void Dispose() { }
    }
}
