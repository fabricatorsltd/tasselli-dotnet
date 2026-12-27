using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxRejectionTests
{
    private const string Recipient = "ada@example.test";

    [Fact]
    public async Task ARejectedItemFailsAtOnceWhateverTheClassifierSays()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host { Before = (_, _) => Reject("RecipientLimit") };
        await using ServiceProvider provider = host.Services(fixture);
        await EnqueueAsync(provider);

        Assert.Equal(1, await DispatchAsync(provider));
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(0, await DispatchAsync(provider));

        Assert.Empty(host.Transport.Sent);
        Assert.Empty(host.Classifier.Seen);
        MailOutboxOutcome call = Assert.Single(host.Observer.Failed);
        Assert.Empty(host.Observer.Unknown);
        Assert.Equal("RecipientLimit", call.Reason);
        Assert.Null(call.Failure);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal(1, row.Attempts);
        Assert.Equal("RecipientLimit", row.LastError);
        Assert.Null(row.Payload);
        Assert.Null(row.RenderedPayload);
        Assert.NotNull(row.CompletedUtcTicks);
        MailDeliveryLogRecord log = await context
            .Set<MailDeliveryLogRecord>()
            .SingleAsync();
        Assert.Equal(MailDeliveryStatus.Failed, log.Status);
        Assert.Equal("RecipientLimit", log.Error);
        Assert.Contains(host.Logs.Lines, line => line.Contains("Failed"));
        Assert.DoesNotContain(host.Logs.Lines, line =>
            line.Contains(Recipient, StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWrappedRejectionKeepsItsCode(bool hostStops)
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        using var stopping = new CancellationTokenSource();
        var host = new Host
        {
            Before = async (_, _) =>
            {
                if (hostStops)
                {
                    await stopping.CancelAsync();
                }
                throw new InvalidOperationException(
                    "template",
                    new AggregateException(
                        new TimeoutException(),
                        new MailOutboxRejectedException("Blocked")
                    )
                );
            },
        };
        await using ServiceProvider provider = host.Services(fixture);
        await EnqueueAsync(provider);

        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync(stopping.Token);

        Assert.Empty(host.Classifier.Seen);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("Blocked", row.LastError);
    }

    [Fact]
    public async Task TheLocaleResolverCanRejectAnItem()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host();
        await using ServiceProvider provider = host.Services(
            fixture,
            resolver: new RejectingResolver()
        );
        await EnqueueAsync(provider);

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Equal(0, host.Calls);
        Assert.Empty(host.Classifier.Seen);
        Assert.Equal("NoLocale", Assert.Single(host.Observer.Failed).Reason);
    }

    [Fact]
    public async Task AnyOtherRendererErrorStillAsksTheClassifier()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host
        {
            Before = (_, _) =>
                throw new InvalidOperationException(
                    "render",
                    new TimeoutException("render")
                ),
        };
        await using ServiceProvider provider = host.Services(fixture);
        await EnqueueAsync(provider);

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Equal(
            MailFailureStage.Render,
            Assert.Single(host.Classifier.Seen)
        );
        string line = Assert.Single(host.Logs.Lines);
        Assert.EndsWith(" after InvalidOperationException.", line);
        Assert.DoesNotContain("render", line);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Pending,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    // The first attempt may have reached the receiver, so the item never ends
    // Failed. Its stored rendering is removed by hand: with it the renderer is
    // not asked again.
    [Fact]
    public async Task ARejectionAfterAnUnknownAttemptEndsUnknown()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host
        {
            Before = (_, calls) =>
                calls > 1 ? Reject("Blocked") : Task.CompletedTask,
        };
        host.Transport.Behavior = (_, _) =>
            throw new MailSubmissionException(MailFailure.UnknownOutcome);
        await using ServiceProvider provider = host.Services(fixture, options =>
            options.ResendUnknownOutcome = true
        );
        await EnqueueAsync(provider);
        Assert.Equal(1, await DispatchAsync(provider));
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                1,
                await context
                    .Set<MailOutboxRecord>()
                    .Where(row =>
                        row.State == MailOutboxState.Pending
                        && row.UnknownAttempts == 1
                    )
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(
                            row => row.RenderedPayload,
                            (byte[]?)null
                        )
                    )
            );
        }
        fixture.Clock.Advance(TimeSpan.FromHours(2));

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Single(host.Transport.Sent);
        Assert.Empty(host.Observer.Failed);
        Assert.Equal("Blocked", Assert.Single(host.Observer.Unknown).Reason);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord row = await check
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.UnknownOutcome, row.State);
        Assert.Equal("Blocked", row.LastError);
        Assert.NotNull(row.Payload);
    }

    [Fact]
    public async Task ANewerItemWithTheSameKeyWinsOverARejection()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host();
        await using ServiceProvider provider = host.Services(fixture);
        MailOutboxItem item = MailOutboxFixture.Item(Recipient) with
        {
            SupersedeKey = "reminder:ada",
        };
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        Guid first = (await outbox.EnqueueAndSaveAsync(item)).ItemId;
        host.Before = async (_, _) =>
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            await using MailOutboxContext context = fixture.CreateDbContext();
            await provider
                .GetRequiredService<IMailOutboxWriter>()
                .EnqueueAsync(item, context);
            await context.SaveChangesAsync();
            await Reject("RecipientLimit");
        };

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Empty(host.Observer.Failed);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord row = (
            await check.Set<MailOutboxRecord>().FindAsync(first)
        )!;
        Assert.Equal(MailOutboxState.Superseded, row.State);
        Assert.Null(row.Payload);
    }

    [Fact]
    public async Task ATransportThatThrowsTheSameExceptionLeavesTheOutcomeUnknown()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host();
        host.Transport.Behavior = (_, _) =>
            throw new MailOutboxRejectedException("Blocked");
        await using ServiceProvider provider = host.Services(fixture);
        await EnqueueAsync(provider);

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Equal(
            MailFailureStage.Submit,
            Assert.Single(host.Classifier.Seen)
        );
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.UnknownOutcome,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    [Fact]
    public async Task ARejectionDuringAHostStopIsRecorded()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        using var stopping = new CancellationTokenSource();
        var host = new Host
        {
            Before = async (_, _) =>
            {
                await stopping.CancelAsync();
                await Reject("Blocked");
            },
        };
        await using ServiceProvider provider = host.Services(fixture);
        await EnqueueAsync(provider);

        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync(stopping.Token);

        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Failed,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    [Fact]
    public async Task ARejectionWhileThePreviewRendersOnlySkipsThePreview()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var host = new Host
        {
            Before = (_, calls) =>
                calls > 1 ? Reject("RecipientLimit") : Task.CompletedTask,
        };
        await using ServiceProvider provider = host.Services(
            fixture,
            previews: options => options.Enabled = true
        );
        await EnqueueAsync(provider);

        Assert.Equal(1, await DispatchAsync(provider));

        Assert.Equal(2, host.Calls);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
        Assert.Empty(await context.Set<MailPreviewRecord>().ToArrayAsync());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("limit; failure=Rejected")]
    [InlineData("ada@example.test")]
    [InlineData("Limite raggiunto")]
    [InlineData("nul\0")]
    [InlineData(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )]
    public void AReasonIsAShortCode(string? reason) =>
        Assert.Throws<ArgumentException>(() =>
            new MailOutboxRejectedException(reason!)
        );

    private static Task Reject(string reason) =>
        throw new MailOutboxRejectedException(reason);

    private static Task<MailEnqueueResult> EnqueueAsync(
        ServiceProvider provider
    ) =>
        provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item(Recipient));

    private static Task<int> DispatchAsync(ServiceProvider provider) =>
        provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();

    // Before runs ahead of the template renderer with the number of the call.
    private sealed class Host
    {
        public Func<MailOutboxEntry, int, Task> Before { get; set; } =
            (_, _) => Task.CompletedTask;

        public int Calls { get; set; }

        public RecordingTransport Transport { get; } = new();

        public RetryingClassifier Classifier { get; } = new();

        public OutcomeObserver Observer { get; } = new();

        public LogLines Logs { get; } = new();

        public ServiceProvider Services(
            MailOutboxFixture fixture,
            Action<MailOutboxOptions>? configure = null,
            Action<MailPreviewOptions>? previews = null,
            IMailOutboxLocaleResolver? resolver = null
        ) =>
            fixture.Services(
                Transport,
                configure,
                services =>
                {
                    services.AddSingleton<IMailFailureClassifier>(Classifier);
                    services.AddSingleton<IMailOutboxObserver>(Observer);
                    services.AddSingleton<ILoggerProvider>(Logs);
                    if (resolver is not null)
                    {
                        services.AddSingleton(resolver);
                    }
                    services.AddScoped<TemplateMailOutboxRenderer>();
                    services.AddScoped<IMailOutboxRenderer>(
                        provider => new Renderer(
                            this,
                            provider.GetRequiredService<TemplateMailOutboxRenderer>()
                        )
                    );
                },
                previews
            );
    }

    private sealed class Renderer(Host host, IMailOutboxRenderer inner)
        : IMailOutboxRenderer
    {
        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            await host.Before(entry, ++host.Calls);
            return await inner.RenderAsync(
                entry,
                model,
                locale,
                itemImages,
                cancellationToken
            );
        }
    }

    private sealed class RejectingResolver : IMailOutboxLocaleResolver
    {
        public ValueTask<string?> ResolveAsync(
            MailOutboxEntry item,
            CancellationToken cancellationToken
        ) => throw new MailOutboxRejectedException("NoLocale");
    }

    private sealed class RetryingClassifier : IMailFailureClassifier
    {
        public ConcurrentQueue<MailFailureStage> Seen { get; } = new();

        public MailFailureVerdict Classify(MailFailureContext context)
        {
            Seen.Enqueue(context.Stage);
            return new(MailRetryDecision.Retry, "CustomRetry");
        }
    }

    private sealed class OutcomeObserver : IMailOutboxObserver
    {
        public ConcurrentQueue<MailOutboxOutcome> Failed { get; } = new();

        public ConcurrentQueue<MailOutboxOutcome> Unknown { get; } = new();

        public Task OnFailedAsync(
            MailOutboxOutcome outcome,
            DbContext context,
            CancellationToken cancellationToken
        )
        {
            Failed.Enqueue(outcome);
            return Task.CompletedTask;
        }

        public Task OnUnknownOutcomeAsync(
            MailOutboxOutcome outcome,
            DbContext context,
            CancellationToken cancellationToken
        )
        {
            Unknown.Enqueue(outcome);
            return Task.CompletedTask;
        }
    }

    // The outbox lines with their exceptions; EF's own command logging is left
    // out.
    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();

        public ILogger CreateLogger(string categoryName) =>
            categoryName.StartsWith("Tasselli.", StringComparison.Ordinal)
                ? this
                : Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => Lines.Enqueue(formatter(state, exception) + exception);

        public void Dispose() { }
    }
}
