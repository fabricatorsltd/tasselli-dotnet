using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// Renderings that cannot be stopped: they block the thread they got and never
// look at their token.
public sealed class MailOutboxStuckRenderingTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(20);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheBatchGoesOnWithoutARenderingThatBlocksItsThread(
        bool resolver
    )
    {
        using var stuck = new StuckWork();
        await using var host = new Host(stuck, resolver: resolver);
        await host.InitializeAsync();
        Guid item = await host.EnqueueAsync("stuck@example.test", "stuck");
        for (int index = 0; index < 9; index++)
        {
            await host.EnqueueAsync(index + "@example.test");
        }

        await host.DispatchAsync(stuck, 1);

        Assert.Equal(9, host.Transport.Sent.Count);
        Assert.DoesNotContain(host.Transport.Sent, mail =>
            mail.To[0] == "stuck@example.test"
        );
        MailOutboxRecord row = await host.RowAsync(item);
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("RenderFailed", row.LastError);
        Assert.Equal(1, row.Attempts);
    }

    // The stop waits for the one under way at most until its limit.
    [Fact]
    public async Task NoRenderingStartsAfterAHostStop()
    {
        using var stuck = new StuckWork();
        await using var host = new Host(stuck, options =>
            options.Parallelism = 1
        );
        await host.InitializeAsync();
        var items = new List<Guid>();
        for (int index = 0; index < 4; index++)
        {
            items.Add(
                await host.EnqueueAsync(
                    "stuck" + index + "@example.test",
                    "template" + index
                )
            );
        }

        await host.DispatchAsync(stuck, 1, stop: true);

        Assert.Single(stuck.Started);
        foreach (Guid item in items)
        {
            MailOutboxRecord row = await host.RowAsync(item);
            Assert.Equal(MailOutboxState.Pending, row.State);
            Assert.Equal(0, row.Attempts);
        }
    }

    // It keeps what it was given until it ends, and nobody uses what it returns
    // or throws then.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheLateEndOfARenderingChangesNothing(bool throws)
    {
        string text = "late " + Guid.NewGuid();
        using var stuck = new StuckWork { Error = throws ? text : null };
        await using var host = new Host(stuck);
        await host.InitializeAsync();
        Guid item = await host.EnqueueAsync("stuck@example.test", "stuck");
        var unobserved = new ConcurrentQueue<string>();
        void Collect(object? sender, UnobservedTaskExceptionEventArgs args) =>
            unobserved.Enqueue(args.Exception.ToString());
        TaskScheduler.UnobservedTaskException += Collect;
        try
        {
            await host.DispatchAsync(stuck, 1);
            string before = JsonSerializer.Serialize(await host.RowAsync(item));
            Assert.False(stuck.Released.IsCompleted);

            stuck.Release("stuck@example.test");
            await stuck.Released.WaitAsync(Guard);
            await host.EnqueueAsync("bob@example.test", "stuck");
            await host.DispatchUntilAsync(() => !host.Transport.Sent.IsEmpty);
            GC.Collect();
            GC.WaitForPendingFinalizers();

            Assert.True(Assert.Single(stuck.Late).Usable);
            Assert.Equal(
                "bob@example.test",
                Assert.Single(host.Transport.Sent).To[0]
            );
            Assert.Equal(
                before,
                JsonSerializer.Serialize(await host.RowAsync(item))
            );
            Assert.DoesNotContain(unobserved, error =>
                error.Contains(text, StringComparison.Ordinal)
            );
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Collect;
        }
    }

    // Only the mail with the same sender and template waits for it.
    [Fact]
    public async Task ATemplateLeftBehindIsNotRenderedAgainUntilItEnds()
    {
        using var stuck = new StuckWork();
        await using var host = new Host(stuck);
        await host.InitializeAsync();
        await host.EnqueueAsync("stuck@example.test", "news");
        await host.DispatchAsync(stuck, 1);
        Guid waiting = await host.EnqueueAsync("ada@example.test", "news");
        await host.EnqueueAsync("bob@example.test");
        await host.EnqueueAsync("cy@example.test", "news", "box");

        await host.DispatchAsync(stuck, 0);

        Assert.Equal(
            "bob@example.test",
            Assert.Single(host.Transport.Sent).To[0]
        );
        Assert.Equal(
            "cy@example.test",
            Assert.Single(host.Connected.Sent).To[0]
        );
        Assert.DoesNotContain("ada@example.test", stuck.Started);
        MailOutboxRecord row = await host.RowAsync(waiting);
        Assert.Equal(MailOutboxState.Pending, row.State);
        Assert.Equal(0, row.Attempts);
        Assert.Null(row.LastError);
        Assert.True(row.DueUtcTicks > host.Clock.GetUtcNow().UtcTicks);

        stuck.Release("stuck@example.test");
        await stuck.Released.WaitAsync(Guard);
        await host.DispatchUntilAsync(() => host.Transport.Sent.Count == 2);

        row = await host.RowAsync(waiting);
        Assert.Equal(MailOutboxState.Accepted, row.State);
        Assert.Equal(1, row.Attempts);
    }

    // Four texts left behind stop the rendering of their sender, not its sending
    // and not the other senders.
    [Fact]
    public async Task FourTemplatesLeftBehindStopRenderingButNotSending()
    {
        using var stuck = new StuckWork();
        await using var host = new Host(stuck);
        await host.InitializeAsync();
        // Rendered, and not sent at the first attempt.
        host.Transport.Behavior = (_, _) =>
            throw new MailSubmissionException(MailFailure.Unavailable);
        Guid rendered = await host.EnqueueAsync("ada@example.test");
        await host.DispatchAsync(stuck, 0);
        Assert.NotNull((await host.RowAsync(rendered)).RenderedPayload);
        host.Transport.Behavior = null;
        host.Transport.Sent.Clear();
        var left = new List<Guid>();
        for (int index = 1; index <= 4; index++)
        {
            left.Add(
                await host.EnqueueAsync(
                    "stuck" + index + "@example.test",
                    "template" + index
                )
            );
        }
        await host.DispatchAsync(stuck, 4);
        Assert.Empty(host.Warnings());
        Guid[] waiting =
        [
            await host.EnqueueAsync("bob@example.test", "template5"),
            await host.EnqueueAsync("cy@example.test", "template6"),
        ];
        await host.EnqueueAsync("dan@example.test", "template5", "box");

        for (int pass = 0; pass < 3; pass++)
        {
            host.Clock.Advance(TimeSpan.FromMinutes(1));
            await host.DispatchAsync(stuck, 0);
        }

        Assert.Equal(
            "ada@example.test",
            Assert.Single(host.Transport.Sent).To[0]
        );
        Assert.Equal(
            "dan@example.test",
            Assert.Single(host.Connected.Sent).To[0]
        );
        foreach (Guid id in waiting)
        {
            MailOutboxRecord row = await host.RowAsync(id);
            Assert.Equal(MailOutboxState.Pending, row.State);
            Assert.Equal(0, row.Attempts);
        }
        string warning = Assert.Single(host.Warnings());
        Assert.StartsWith(
            "No mail of one sender",
            warning,
            StringComparison.Ordinal
        );
        Assert.All(left, id =>
            Assert.Contains(id.ToString(), warning, StringComparison.Ordinal)
        );
        Assert.Contains("template4", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("@", warning, StringComparison.Ordinal);

        stuck.Release("stuck1@example.test");
        await stuck.Released.WaitAsync(Guard);
        await host.DispatchUntilAsync(() => host.Transport.Sent.Count == 3);
        Assert.Single(host.Warnings());
    }

    // Parallelism starts the same template several times before the first of
    // them runs out of time.
    [Fact]
    public async Task OneTemplateLeftBehindSeveralTimesDoesNotStopTheOthers()
    {
        using var stuck = new StuckWork();
        await using var host = new Host(stuck, options =>
            options.Parallelism = 4
        );
        await host.InitializeAsync();
        for (int index = 1; index <= 4; index++)
        {
            await host.EnqueueAsync("stuck" + index + "@example.test", "news");
        }

        await host.DispatchAsync(stuck, 4, together: true);
        await host.EnqueueAsync("bob@example.test");
        await host.DispatchAsync(stuck, 0);

        Assert.Equal(
            "bob@example.test",
            Assert.Single(host.Transport.Sent).To[0]
        );
        Assert.Empty(host.Warnings());
    }

    // The preview of a sent mail renders its template a second time.
    [Fact]
    public async Task APreviewThatNeverEndsDoesNotHoldTheBatch()
    {
        using var stuck = new StuckWork { Previews = true };
        await using var host = new Host(stuck);
        await host.InitializeAsync();
        Guid item = await host.EnqueueAsync("stuck@example.test", "stuck");
        await host.EnqueueAsync("bob@example.test");

        await host.DispatchAsync(stuck, 1);

        Assert.Equal(2, host.Transport.Sent.Count);
        Assert.Equal(
            MailOutboxState.Accepted,
            (await host.RowAsync(item)).State
        );
        await using MailOutboxContext context = host.Fixture.CreateDbContext();
        Assert.NotEqual(
            item,
            (await context.Set<MailPreviewRecord>().SingleAsync()).ItemId
        );
    }

    // Another database has templates of its own, and host code that reads the
    // ambient database keeps the one it started with.
    [Fact]
    public async Task ARenderingLeftBehindBelongsToItsDatabase()
    {
        using var stuck = new StuckWork();
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        var clock = new HeldTimers(TimeProvider.System);
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                Host.AddStuck(services, stuck, false);
            }
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(MailTenantFixture.Item("stuck@example.test"));
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        Task<bool> pass = Task.Run(async () =>
            await dispatcher.PassAsync(fixture.Database(1), default)
        );
        await stuck.StartedAsync();
        await clock.FireAsync(Limit);
        await pass.WaitAsync(Guard);
        foreach (int database in new[] { 1, 2 })
        {
            await outbox
                .For(fixture.Database(database))
                .EnqueueAndSaveAsync(
                    MailTenantFixture.Item(database + "@example.test")
                );
            await dispatcher.PassAsync(fixture.Database(database), default);
        }

        Assert.Equal("2@example.test", Assert.Single(transport.Sent).To[0]);
        stuck.Release("stuck@example.test");
        await stuck.Released.WaitAsync(Guard);
        Assert.Equal((short)1, Assert.Single(stuck.Late).Database);
    }

    // A template that searches a long text by culture took minutes in one call.
    [Fact]
    public async Task ATemplateThatSearchesALongTextDoesNotHoldTheBatch()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await new EfMailTemplateStore<MailOutboxContext>(fixture).SaveAsync(
            "qa",
            "search",
            "en",
            new(
                "Hello",
                "{{ s = 'a' * 1000000\n t = ('a' * 500000) + 'b'\n x = string.index_of s t null null 'CurrentCultureIgnoreCase' }}done"
            ),
            null,
            MailOutboxFixture.Start,
            default
        );
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item(key: "search"));
        for (int index = 0; index < 9; index++)
        {
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(index + "@example.test")
            );
        }

        await Task.Run(() =>
                provider
                    .GetRequiredService<
                        MailOutboxDispatcher<MailOutboxContext>
                    >()
                    .DispatchOnceAsync()
            )
            .WaitAsync(Guard);

        Assert.Equal(10, transport.Sent.Count);
    }

    private sealed class Host : IAsyncDisposable
    {
        private readonly LogLines _logs = new();
        private readonly HeldTimers _timers;
        private readonly ServiceProvider _provider;

        public MailOutboxFixture Fixture { get; } = new();

        public TestClock Clock => Fixture.Clock;

        public RecordingTransport Transport { get; } = new();

        public RecordingConnectedTransport Connected { get; } = new();

        public Host(
            StuckWork stuck,
            Action<MailOutboxOptions>? configure = null,
            bool resolver = false
        )
        {
            _timers = new(Fixture.Clock);
            _provider = Fixture.Services(
                Transport,
                configure,
                services =>
                {
                    services.AddSingleton<TimeProvider>(_timers);
                    services.AddSingleton<IConnectedMailTransport>(Connected);
                    services.AddSingleton<ILoggerProvider>(_logs);
                    AddStuck(services, stuck, resolver);
                },
                previews => previews.Enabled = stuck.Previews
            );
        }

        public Task InitializeAsync() => Fixture.InitializeAsync();

        public static void AddStuck(
            IServiceCollection services,
            StuckWork stuck,
            bool resolver
        )
        {
            services.AddSingleton(stuck);
            services.AddScoped<ScopedPart>();
            services.AddScoped<IMailOutboxRenderer>(
                provider => new StuckRenderer(
                    stuck,
                    provider.GetRequiredService<ScopedPart>(),
                    !resolver
                )
            );
            if (resolver)
            {
                services.AddScoped<IMailOutboxLocaleResolver, StuckResolver>();
            }
        }

        public async Task<Guid> EnqueueAsync(
            string recipient,
            string key = "welcome",
            string? sender = null
        ) =>
            (
                await _provider
                    .GetRequiredService<IMailOutbox>()
                    .EnqueueAndSaveAsync(
                        MailOutboxFixture.Item(recipient, key) with
                        {
                            Sender = sender,
                        }
                    )
            ).ItemId;

        // One batch, in which so many renderings run out of time, one after the
        // other or all together. With stop, the host stops during the first.
        public async Task DispatchAsync(
            StuckWork stuck,
            int late,
            bool together = false,
            bool stop = false
        )
        {
            using var stopping = new CancellationTokenSource();
            Task<int> pass = Task.Run(() =>
                _provider
                    .GetRequiredService<
                        MailOutboxDispatcher<MailOutboxContext>
                    >()
                    .DispatchOnceAsync(stopping.Token)
            );
            int each = together ? late : 1;
            for (int done = 0; done < late; done += each)
            {
                for (int index = 0; index < each; index++)
                {
                    await stuck.StartedAsync();
                }
                if (stop)
                {
                    await stopping.CancelAsync();
                }
                for (int index = 0; index < each; index++)
                {
                    await _timers.FireAsync(Limit);
                }
            }
            await pass.WaitAsync(Guard);
        }

        // The end of a rendering is noticed a moment after its scope is gone.
        public async Task DispatchUntilAsync(Func<bool> done)
        {
            for (int index = 0; index < 100 && !done(); index++)
            {
                Clock.Advance(TimeSpan.FromSeconds(10));
                await _provider
                    .GetRequiredService<
                        MailOutboxDispatcher<MailOutboxContext>
                    >()
                    .DispatchOnceAsync();
                await Task.Delay(10);
            }
            Assert.True(done());
        }

        public async Task<MailOutboxRecord> RowAsync(Guid id)
        {
            await using MailOutboxContext context = Fixture.CreateDbContext();
            return await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Id == id);
        }

        public string[] Warnings() =>
            [
                .. _logs.Lines.Where(line =>
                    line.StartsWith("No mail ", StringComparison.Ordinal)
                ),
            ];

        public async ValueTask DisposeAsync()
        {
            await _provider.DisposeAsync();
            await Fixture.DisposeAsync();
        }
    }

    // Blocks the thread for each recipient that starts with "stuck", until the
    // test lets it go.
    private sealed class StuckWork : IDisposable
    {
        private readonly SemaphoreSlim _started = new(0);
        private readonly ConcurrentDictionary<
            string,
            ManualResetEventSlim
        > _gates = new();
        private readonly TaskCompletionSource _released = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private volatile bool _ended;

        public string? Error { get; init; }

        public bool Previews { get; init; }

        public ConcurrentQueue<string> Started { get; } = new();

        public ConcurrentQueue<(short? Database, bool Usable)> Late { get; } =
            new();

        // The service scope of the first one that ended is gone.
        public Task Released => _released.Task;

        public async Task StartedAsync() =>
            Assert.True(await _started.WaitAsync(Guard));

        public void Release(string recipient) => Gate(recipient).Set();

        public void Run(
            string recipient,
            ScopedPart part,
            JsonElement? model = null
        )
        {
            bool again = Started.Contains(recipient);
            Started.Enqueue(recipient);
            if (
                !recipient.StartsWith("stuck", StringComparison.Ordinal)
                || Previews && !again
            )
            {
                return;
            }
            _started.Release();
            Gate(recipient).Wait();
            if (_ended)
            {
                return;
            }
            Late.Enqueue(
                (
                    MailDispatchContext.DatabaseIndex,
                    !part.Disposed && model?.GetRawText().Length != 0
                )
            );
            part.Last = true;
            if (Error is { } error)
            {
                throw new InvalidOperationException(error);
            }
        }

        public void Gone() => _released.TrySetResult();

        public void Dispose()
        {
            _ended = true;
            foreach (ManualResetEventSlim gate in _gates.Values)
            {
                gate.Set();
            }
        }

        private ManualResetEventSlim Gate(string recipient) =>
            _gates.GetOrAdd(recipient, _ => new());
    }

    private sealed class ScopedPart(StuckWork stuck) : IDisposable
    {
        public bool Disposed { get; private set; }

        public bool Last { get; set; }

        public void Dispose()
        {
            Disposed = true;
            if (Last)
            {
                stuck.Gone();
            }
        }
    }

    private sealed class StuckRenderer(
        StuckWork stuck,
        ScopedPart part,
        bool blocks
    ) : IMailOutboxRenderer
    {
        public Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            if (blocks)
            {
                stuck.Run(entry.Recipient, part, model);
            }
            return Task.FromResult(
                new MailOutboxRendering(
                    new("en", null, "Hi", "Hello", null),
                    []
                )
            );
        }
    }

    private sealed class StuckResolver(StuckWork stuck, ScopedPart part)
        : IMailOutboxLocaleResolver
    {
        public ValueTask<string?> ResolveAsync(
            MailOutboxEntry item,
            CancellationToken cancellationToken
        )
        {
            stuck.Run(item.Recipient, part);
            return ValueTask.FromResult<string?>(null);
        }
    }

    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();

        public ILogger CreateLogger(string categoryName) =>
            categoryName.StartsWith("Tasselli.", StringComparison.Ordinal)
                ? this
                : NullLogger.Instance;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => Lines.Enqueue(formatter(state, exception));

        public void Dispose() { }
    }
}
