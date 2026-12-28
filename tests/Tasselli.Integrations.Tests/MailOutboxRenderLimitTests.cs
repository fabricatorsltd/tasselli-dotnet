using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxRenderLimitTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    // Far above what a stop takes, far below what the slow template needs.
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(20);

    // The template is running when its time ends: the item fails like any
    // other rendering failure and the rest of the batch goes on.
    [Fact]
    public async Task ATemplateThatKeepsRunningIsStoppedAndTheOthersAreSent()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await SaveAsync(fixture, "slow", SlowTemplate.Source);
        var transport = new RecordingTransport();
        var clock = new HeldTimers(fixture.Clock);
        using var scriban = new ScribanTemplateRenderer();
        var renderer = new StartedRenderer(scriban);
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddSingleton<ITemplateRenderer>(renderer);
            }
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        Guid slow = (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(key: "slow")
            )
        ).ItemId;
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        Guid other = (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item("bob@example.test")
            )
        ).ItemId;

        // The engine blocks its thread while it runs.
        Task<int> pass = Task.Run(() =>
            provider
                .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
                .DispatchOnceAsync()
        );
        await renderer.Started.Task.WaitAsync(Guard);
        // Its own timer, taken while it runs: when the machine stalls, the slow
        // template can end by the limit of one expression, and the next timer
        // is the one of the other mail.
        Action fire = await clock.TakeAsync(Limit);
        await Task.Delay(200);
        fire();
        await pass.WaitAsync(Guard);
        Assert.True(renderer.Slow.IsCancellationRequested);

        Assert.Equal(
            "bob@example.test",
            Assert.Single(Assert.Single(transport.Sent).To)
        );
        await using MailOutboxContext context = fixture.CreateDbContext();
        Dictionary<Guid, MailOutboxRecord> rows = await context
            .Set<MailOutboxRecord>()
            .ToDictionaryAsync(row => row.Id);
        Assert.Equal(MailOutboxState.Failed, rows[slow].State);
        Assert.Equal("RenderFailed", rows[slow].LastError);
        Assert.Equal(1, rows[slow].Attempts);
        Assert.Equal(MailOutboxState.Accepted, rows[other].State);
    }

    // The limit covers the host's own renderer and locale resolver when they
    // observe the token.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HostCodeThatWaitsIsStoppedByTheSameLimit(bool resolver)
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        var clock = new HeldTimers(fixture.Clock);
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                if (resolver)
                {
                    services.AddScoped<
                        IMailOutboxLocaleResolver,
                        WaitingResolver
                    >();
                }
                else
                {
                    services.AddScoped<IMailOutboxRenderer, WaitingRenderer>();
                }
            }
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        Task<int> pass = provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        await clock.FireAsync(Limit);
        await pass.WaitAsync(Guard);

        Assert.Empty(transport.Sent);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("RenderFailed", row.LastError);
        Assert.Equal(1, row.Attempts);
    }

    // One that ends with its token reports its own error, here one to retry.
    [Fact]
    public async Task ARendererThatObservesItsTokenKeepsItsOwnError()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        var clock = new HeldTimers(fixture.Clock);
        await using ServiceProvider provider = fixture.Services(
            new(),
            extra: services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddScoped<IMailOutboxRenderer, FailingRenderer>();
            }
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        Task<int> pass = provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        await clock.FireAsync(Limit);
        await pass.WaitAsync(Guard);

        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Pending, row.State);
        Assert.Equal("Transient", row.LastError);
        Assert.Equal(1, row.Attempts);
    }

    // It observes its token by blocking the thread that cancels it.
    [Fact]
    public async Task ARendererThatBlocksItsCancellationDoesNotHoldTheBatch()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        using var renderer = new BlockedCancellationRenderer();
        var clock = new HeldTimers(fixture.Clock);
        await using ServiceProvider provider = fixture.Services(
            new(),
            extra: services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddScoped<IMailOutboxRenderer>(_ => renderer);
            }
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        Task<int> pass = provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        await renderer.Started.WaitAsync(Guard);
        var fired = Task.Run(() => clock.FireAsync(Limit));
        try
        {
            await pass.WaitAsync(Guard);
        }
        finally
        {
            renderer.Release();
            await fired;
        }

        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("RenderFailed", row.LastError);
        Assert.Equal(1, row.Attempts);
    }

    // The services of a rendering are released before the mail is sent.
    [Fact]
    public async Task AServiceThatFailsToCloseDoesNotFailTheMail()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddScoped<
                    IMailOutboxLocaleResolver,
                    ResolverThatFailsToClose
                >()
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();

        Assert.Single(transport.Sent);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    // What was rendered in time counts, and the same text waits until the
    // services are closed.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServiceThatClosesTooLateChangesNoResult(bool fails)
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        var clock = new HeldTimers(fixture.Clock);
        var closing = new SlowClose { Fails = fails };
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddSingleton(closing);
                services.AddScoped<IMailOutboxRenderer, SlowToCloseRenderer>();
            }
        );
        MailOutboxDispatcher<MailOutboxContext> dispatcher =
            provider.GetRequiredService<
                MailOutboxDispatcher<MailOutboxContext>
            >();
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        Guid first = (
            await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item())
        ).ItemId;
        async Task<MailOutboxRecord> RowAsync(Guid id)
        {
            await using MailOutboxContext context = fixture.CreateDbContext();
            return await context
                .Set<MailOutboxRecord>()
                .SingleAsync(row => row.Id == id);
        }

        Task<int> pass = Task.Run(() => dispatcher.DispatchOnceAsync());
        await closing.Started.Task.WaitAsync(Guard);
        await clock.FireAsync(Limit);
        await pass.WaitAsync(Guard);

        MailOutboxRecord row = await RowAsync(first);
        Assert.Equal(
            fails ? MailOutboxState.Pending : MailOutboxState.Accepted,
            row.State
        );
        Assert.Equal(fails ? "Transient" : null, row.LastError);
        Guid second = (
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item("bob@example.test")
            )
        ).ItemId;
        await dispatcher.DispatchOnceAsync();
        Assert.Equal(0, (await RowAsync(second)).Attempts);

        closing.Fails = false;
        closing.End.SetResult();
        for (int index = 0; index < 100; index++)
        {
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
            await dispatcher.DispatchOnceAsync();
            if (transport.Sent.Count == 2)
            {
                break;
            }
            await Task.Delay(10);
        }
        Assert.Equal(2, transport.Sent.Count);
    }

    // The same template would time out again, so it is not retried like a
    // database that does not answer.
    [Fact]
    public async Task ARegularExpressionThatNeverEndsFailsTheItemAtOnce()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await SaveAsync(fixture, "regex", SlowTemplate.OneExpression);
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item(key: "regex"));

        await Task.Run(() =>
                provider
                    .GetRequiredService<
                        MailOutboxDispatcher<MailOutboxContext>
                    >()
                    .DispatchOnceAsync()
            )
            .WaitAsync(Guard);

        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("RenderFailed", row.LastError);
        Assert.Equal(1, row.Attempts);
    }

    private static Task<MailTemplate?> SaveAsync(
        MailOutboxFixture fixture,
        string key,
        string text
    ) =>
        new EfMailTemplateStore<MailOutboxContext>(fixture).SaveAsync(
            "qa",
            key,
            "en",
            new("Hello", text),
            null,
            MailOutboxFixture.Start,
            default
        );

    private sealed class StartedRenderer(ITemplateRenderer inner)
        : ITemplateRenderer
    {
        public TaskCompletionSource Started { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public CancellationToken Slow { get; private set; }

        public Task<string> RenderAsync(
            string source,
            JsonElement data,
            TemplateOutputKind kind,
            CancellationToken cancellationToken = default
        )
        {
            if (source == SlowTemplate.Source)
            {
                Slow = cancellationToken;
                Started.TrySetResult();
            }
            return inner.RenderAsync(source, data, kind, cancellationToken);
        }
    }

    private sealed class WaitingResolver : IMailOutboxLocaleResolver
    {
        public async ValueTask<string?> ResolveAsync(
            MailOutboxEntry item,
            CancellationToken cancellationToken
        )
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return null;
        }
    }

    private sealed class ResolverThatFailsToClose
        : IMailOutboxLocaleResolver,
            IAsyncDisposable
    {
        public ValueTask<string?> ResolveAsync(
            MailOutboxEntry item,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<string?>("en");

        public ValueTask DisposeAsync() =>
            throw new InvalidOperationException();
    }

    private sealed class SlowClose
    {
        public bool Fails { get; set; }

        public TaskCompletionSource Started { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource End { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class SlowToCloseRenderer(SlowClose closing)
        : IMailOutboxRenderer,
            IAsyncDisposable
    {
        public Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        ) =>
            closing.Fails
                ? throw new IOException("The store did not answer.")
                : Task.FromResult(
                    new MailOutboxRendering(
                        new("en", null, "Hi", "Hello", null),
                        []
                    )
                );

        public async ValueTask DisposeAsync()
        {
            closing.Started.TrySetResult();
            await closing.End.Task;
        }
    }

    private sealed class BlockedCancellationRenderer
        : IMailOutboxRenderer,
            IDisposable
    {
        private readonly ManualResetEventSlim _gate = new();
        private readonly TaskCompletionSource _started = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public Task Started => _started.Task;

        public void Release() => _gate.Set();

        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            var never = Task.Delay(Timeout.Infinite, cancellationToken);
            // Added last, so it runs first.
            await using CancellationTokenRegistration blocked =
                cancellationToken.Register(() => _gate.Wait());
            _started.SetResult();
            await never;
            throw new InvalidOperationException();
        }

        public void Dispose() => _gate.Set();
    }

    private sealed class FailingRenderer : IMailOutboxRenderer
    {
        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            try
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            catch (OperationCanceledException error)
            {
                throw new IOException("The store did not answer.", error);
            }
            throw new InvalidOperationException();
        }
    }

    private sealed class WaitingRenderer : IMailOutboxRenderer
    {
        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        }
    }
}

// Sources that keep the engine busy for a minute or more when nothing stops it.
internal static class SlowTemplate
{
    // One statement: each expression ends well within its own time limit.
    public static string Source { get; } =
        "{{ s = 'a' * 6000\n x = ["
        + string.Join(
            ",",
            Enumerable.Repeat("(regex.match s '[ab]*[ac]*[^a-z]x')", 300)
        )
        + "] }}done";

    public const string OneExpression =
        "{{ s = 'a' * 40\n regex.match s '^(a+)+$x' }}done";
}
