using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The mail of a slow text of one customer waits, so that it does not take the
// time of the others. Only the clock of the test ends a rendering or a wait.
public sealed class MailOutboxHeldTextTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task ASlowTextCostsOneItemAndTheOthersWaitLongerEachTime()
    {
        await using var host = new Host();
        await host.InitializeAsync();
        await host.EnqueueSlowAsync(12);
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        await host.EnqueueAsync("bob@example.test");
        await host.EnqueueAsync("cy@example.test");

        await host.DrainAsync(late: 1);

        Assert.Equal(2, host.Transport.Sent.Count);
        MailOutboxRecord[] rows = await host.RowsAsync("news");
        MailOutboxRecord failed = Assert.Single(rows, row =>
            row.State == MailOutboxState.Failed
        );
        Assert.Equal("RenderFailed", failed.LastError);
        MailOutboxRecord[] waiting =
        [
            .. rows.Where(row => row.State == MailOutboxState.Pending),
        ];
        Assert.Equal(11, waiting.Length);
        Assert.All(waiting, row => Assert.Equal(0, row.Attempts));
        Assert.Equal(1, await host.WaitAsync("news"));
        string warning = Assert.Single(host.Warnings());
        Assert.Contains("template news ", warning, StringComparison.Ordinal);
        Assert.Contains(
            failed.Id.ToString(),
            warning,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("@", warning, StringComparison.Ordinal);

        int minutes = 1;
        foreach (int next in new[] { 2, 4, 8, 16, 32, 60, 60 })
        {
            // Not one moment earlier.
            host.Clock.Advance(
                TimeSpan.FromMinutes(minutes) - TimeSpan.FromTicks(1)
            );
            Assert.Equal(0, await host.DispatchAsync());
            host.Clock.Advance(TimeSpan.FromTicks(1));

            await host.DrainAsync(late: 1);

            Assert.Equal(next, await host.WaitAsync("news"));
            minutes = next;
        }
        Assert.Equal(8, host.Warnings().Length);
        Assert.Equal(8, host.Texts.Slow);

        // One that ends in time starts again from a minute.
        host.Texts.Fast = true;
        host.Clock.Advance(TimeSpan.FromMinutes(minutes));
        await host.DrainAsync();
        Assert.Equal(6, host.Transport.Sent.Count);
        host.Texts.Fast = false;
        await host.EnqueueSlowAsync(2);
        await host.DrainAsync(late: 1);
        Assert.Equal(1, await host.WaitAsync("news"));
    }

    // They ran out of time together, not one after the other.
    [Fact]
    public async Task RenderingsThatStartedTogetherCountOnce()
    {
        await using var host = new Host(options => options.Parallelism = 4);
        await host.InitializeAsync();
        await host.EnqueueSlowAsync(8);

        await host.DrainAsync(late: 4, together: true);

        Assert.Equal(4, host.Texts.Slow);
        Assert.Equal(1, await host.WaitAsync("news"));
        Assert.Single(host.Warnings());
    }

    // The Context is different for each item; the resolver reads the customer
    // from it. All of them have the same sender and template.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheVariantOfOneCustomerHoldsNeitherTheCommonTextNorTheOthers(
        bool ignoresItsToken
    )
    {
        await using var host = new Host();
        host.Texts.IgnoresItsToken = ignoresItsToken;
        await host.InitializeAsync();
        for (int index = 0; index < 5; index++)
        {
            await host.EnqueueAsync(
                "a@example.test",
                context: "customer-a:" + index
            );
        }

        await host.DrainAsync(late: 1);
        foreach (string customer in new[] { "customer-b", "customer-c" })
        {
            await host.EnqueueAsync(
                customer + "@example.test",
                context: customer + ":1"
            );
        }
        await host.EnqueueAsync("common@example.test");
        await host.DrainAsync();

        Assert.Equal(
            [
                "common@example.test",
                "customer-b@example.test",
                "customer-c@example.test",
            ],
            host.Transport.Sent.Select(mail => mail.To[0]).Order()
        );
        Assert.Equal(1, host.Texts.Slow);
        MailOutboxRecord[] rows = await host.RowsAsync("welcome");
        Assert.Equal(
            4,
            rows.Count(row =>
                row
                    is {
                        Recipient: "a@example.test",
                        State: MailOutboxState.Pending,
                        Attempts: 0
                    }
            )
        );
        Assert.DoesNotContain(
            "customer-a",
            Assert.Single(host.Warnings()),
            StringComparison.Ordinal
        );
    }

    // The locale that counts is the one of the text, not the one asked for.
    [Fact]
    public async Task ATextIsTheSameForEveryLocaleThatFallsBackToIt()
    {
        await using var host = new Host();
        await host.InitializeAsync();
        await host.SaveAsync("news", "Ciao", "it");
        foreach (string? locale in new[] { "en", "fr", "de-CH", null })
        {
            await host.EnqueueAsync(
                "ada@example.test",
                "news",
                "customer-a:" + locale,
                locale
            );
        }

        await host.DrainAsync(late: 1);
        await host.EnqueueAsync(
            "bob@example.test",
            "news",
            "customer-a:it",
            "it"
        );
        await host.DrainAsync();

        Assert.Equal(1, host.Texts.Slow);
        Assert.Equal(
            "bob@example.test",
            Assert.Single(host.Transport.Sent).To[0]
        );
    }

    // The item waits even when the renderer hides that its text does.
    [Fact]
    public async Task ARendererThatCatchesEveryErrorDoesNotSendAWaitingItem()
    {
        await using var host = new Host(extra: services =>
        {
            services.AddScoped<TemplateMailOutboxRenderer>();
            services.AddScoped<IMailOutboxRenderer, FallbackRenderer>();
        });
        await host.InitializeAsync();
        await host.EnqueueSlowAsync(2);

        await host.DrainAsync(late: 1);

        Assert.Equal("Fallback", Assert.Single(host.Transport.Sent).TextBody);
        MailOutboxRecord row = Assert.Single(
            await host.RowsAsync("news"),
            row => row.State == MailOutboxState.Pending
        );
        Assert.Equal(0, row.Attempts);
        Assert.Null(row.RenderedPayload);
    }

    // It does not use the templates of Tasselli, so only the Context can tell
    // its texts apart.
    [Fact]
    public async Task ARendererOfTheHostHoldsOnlyTheContextThatIsSlow()
    {
        await using var host = new Host(extra: services =>
            services.AddScoped<IMailOutboxRenderer, HostRenderer>()
        );
        await host.InitializeAsync();
        for (int index = 0; index < 5; index++)
        {
            await host.EnqueueAsync("a@example.test", context: "slow");
        }

        await host.DrainAsync(late: 1);
        await host.EnqueueAsync("bob@example.test", context: "customer-b");
        await host.EnqueueAsync("cy@example.test");
        await host.DrainAsync();

        Assert.Equal(2, host.Transport.Sent.Count);
        Assert.Equal(1, host.Texts.Slow);
    }

    // The time of customer a ends in the layout that all of them share. Its own
    // text takes the blame: the variant or, when none was named, the Context.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACommonLayoutNeverTakesTheBlame(bool variant)
    {
        await using var host = new Host(extra: services =>
            services.AddScoped<IMailOutboxRenderer>(
                provider => new LayoutRenderer(
                    provider.GetRequiredService<LocalizedMailTemplates>(),
                    variant
                )
            )
        );
        host.Texts.IsSlow = (source, model) =>
            source == "layout"
            && model.GetProperty("text").GetString() == "slow";
        await host.InitializeAsync();
        await host.SaveAsync(
            "frame",
            "layout",
            kind: TemplateOutputKind.HtmlExplicitEscaping
        );
        for (int index = 0; index < 3; index++)
        {
            await host.EnqueueAsync(
                "a@example.test",
                context: variant ? "customer-a:" + index : "customer-a"
            );
        }

        await host.DrainAsync(late: 1);
        await host.EnqueueAsync("b@example.test", context: "customer-b");
        await host.EnqueueAsync("common@example.test");
        await host.DrainAsync();

        Assert.Equal(1, host.Texts.Slow);
        Assert.Equal(1, await host.WaitAsync("welcome"));
        Assert.Equal(
            ["b@example.test", "common@example.test"],
            host.Transport.Sent.Select(mail => mail.To[0]).Order()
        );
    }

    // Nobody can tell whose text it is, so each slow item takes its own time and
    // no other one waits.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSlowItemsOfASharedTextMakeNoOtherItemWait(
        bool differentContexts
    )
    {
        await using var host = new Host(extra: services =>
        {
            if (differentContexts)
            {
                services.AddScoped<IMailOutboxRenderer, HostRenderer>();
            }
        });
        host.Texts.IsSlow = (_, model) =>
            model.GetProperty("Name").GetString() == "slow";
        await host.InitializeAsync();
        for (int index = 0; index < 10; index++)
        {
            await host.EnqueueAsync(
                "ada@example.test",
                context: differentContexts ? "item" + index : null,
                name: index < 5 ? "slow" : "Ada"
            );
        }

        await host.DrainAsync(late: 5);

        Assert.Equal(5, host.Transport.Sent.Count);
        Assert.Equal(5, host.Texts.Slow);
        Assert.DoesNotContain(await host.RowsAsync("welcome"), row =>
            row.State == MailOutboxState.Pending
        );
        Assert.Equal(differentContexts ? 5 : 0, host.Warnings().Length);
    }

    // More than five seconds are too long for the others, but not a failure.
    [Fact]
    public async Task ATextThatEndsInTimeButSlowlyWaitsAMinuteEachTime()
    {
        await using var host = new Host();
        await host.InitializeAsync();
        await host.EnqueueSlowAsync(9);
        async Task NextAsync(TimeSpan? takes, int sent, int wait)
        {
            host.Texts.Takes = takes;
            await host.DrainAsync(late: takes is null ? 1 : 0);
            Assert.Equal(sent, host.Transport.Sent.Count);
            Assert.Equal(wait, await host.WaitAsync("news"));
            host.Clock.Advance(TimeSpan.FromMinutes(wait));
        }
        TimeSpan slow = TimeSpan.FromSeconds(5) + TimeSpan.FromTicks(1);

        await NextAsync(slow, sent: 1, wait: 1);
        await NextAsync(slow, sent: 2, wait: 1);
        await NextAsync(null, sent: 2, wait: 1);
        // Neither longer nor forgotten.
        await NextAsync(slow, sent: 3, wait: 1);
        await NextAsync(null, sent: 3, wait: 2);

        host.Texts.Takes = TimeSpan.FromSeconds(5);
        await host.DrainAsync();
        Assert.Equal(7, host.Transport.Sent.Count);
        Assert.Equal(5, host.Warnings().Length);
        // One that fails took the time all the same.
        host.Texts.Takes = slow;
        host.Texts.Fails = true;
        await host.EnqueueSlowAsync(3);
        await host.DrainAsync();
        Assert.Equal(10, host.Texts.Slow);
    }

    // The second rendering of an item is the one of its preview.
    [Fact]
    public async Task ASlowPreviewHoldsThePreviewsAndNotTheMail()
    {
        await using var host = new Host(
            extra: services =>
            {
                services.AddScoped<IMailOutboxRenderer, HostRenderer>();
                services.AddSingleton<ConcurrentDictionary<Guid, bool>>();
            },
            previews: true
        );
        await host.InitializeAsync();
        for (int index = 0; index < 4; index++)
        {
            await host.EnqueueAsync("ada@example.test", context: "customer-a");
        }

        await host.DrainAsync(late: 1);

        Assert.Equal(4, host.Transport.Sent.Count);
        Assert.Equal(1, host.Texts.Slow);
        Assert.Contains(
            "no preview with",
            Assert.Single(host.Warnings()),
            StringComparison.Ordinal
        );
        Assert.Single(host.Logs.Lines, line =>
            line.StartsWith("Mail preview", StringComparison.Ordinal)
        );
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        await host.EnqueueAsync("ada@example.test", context: "customer-a");
        await host.DrainAsync(late: 1);
        Assert.Equal(5, host.Transport.Sent.Count);
        Assert.Equal(2, host.Texts.Slow);
    }

    // Fifteen previews of one sender do not stop its mail, sixteen stop the node.
    [Fact]
    public async Task PreviewsLeftBehindCountForTheNodeOnly()
    {
        await using var host = new Host(
            options =>
            {
                options.BatchSize = 16;
                options.Parallelism = 16;
            },
            services =>
            {
                services.AddScoped<IMailOutboxRenderer, HostRenderer>();
                services.AddSingleton<ConcurrentDictionary<Guid, bool>>();
            },
            previews: true
        );
        host.Texts.IgnoresItsToken = true;
        await host.InitializeAsync();
        for (int index = 0; index < 15; index++)
        {
            await host.EnqueueAsync("ada@example.test", "news" + index);
        }
        await host.DrainAsync(late: 15, together: true);
        await host.EnqueueAsync("ada@example.test", "news15");
        await host.DrainAsync(late: 1);
        Assert.Equal(16, host.Transport.Sent.Count);

        await host.EnqueueAsync("ada@example.test", "news16");
        await host.DrainAsync();

        Assert.Equal(16, host.Transport.Sent.Count);
        Assert.StartsWith(
            "No mail is rendered on this node",
            Assert.Single(host.Logs.Lines, line =>
                line.StartsWith("No mail", StringComparison.Ordinal)
            ),
            StringComparison.Ordinal
        );
    }

    // Fifteen of five senders do not stop a sixth one, sixteen do.
    [Fact]
    public async Task SixteenTextsLeftBehindStopTheRenderingOfTheNode()
    {
        await using var host = new Host(options =>
        {
            options.BatchSize = 16;
            options.Parallelism = 16;
        });
        host.Texts.IgnoresItsToken = true;
        await host.InitializeAsync();
        for (int index = 0; index < 16; index++)
        {
            await host.SaveAsync("news" + index, "slow");
        }
        for (int index = 0; index < 15; index++)
        {
            await host.EnqueueAsync(
                "ada@example.test",
                "news" + index,
                sender: "box" + index / 3
            );
        }
        await host.DrainAsync(late: 15, together: true);
        await host.EnqueueAsync("bob@example.test", sender: "other");
        await host.DrainAsync();
        Assert.Single(host.Connected.Sent);
        await host.EnqueueAsync("ada@example.test", "news15", sender: "box5");
        await host.DrainAsync(late: 1);

        await host.EnqueueAsync("cy@example.test", sender: "other");
        for (int pass = 0; pass < 3; pass++)
        {
            await host.DrainAsync();
            host.Clock.Advance(TimeSpan.FromMinutes(1));
        }

        Assert.Single(host.Connected.Sent);
        MailOutboxRecord row = Assert.Single(
            await host.RowsAsync("welcome"),
            row => row.State == MailOutboxState.Pending
        );
        Assert.Equal(0, row.Attempts);
        string warning = Assert.Single(host.Logs.Lines, line =>
            line.StartsWith(
                "No mail is rendered on this node",
                StringComparison.Ordinal
            )
        );
        Assert.Contains("news15", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("@", warning, StringComparison.Ordinal);

        // The end of a rendering is noticed a moment later.
        host.Texts.Dispose();
        for (int pass = 0; pass < 500; pass++)
        {
            await host.DrainAsync();
            if (host.Connected.Sent.Count == 2)
            {
                break;
            }
            host.Clock.Advance(TimeSpan.FromSeconds(10));
            await Task.Delay(10);
        }
        Assert.Equal(2, host.Connected.Sent.Count);
    }

    // An hour after its wait a text starts again from a minute.
    [Theory]
    [InlineData(59, 2)]
    [InlineData(60, 1)]
    public async Task AHeldTextIsForgottenAnHourAfterItsWait(
        int minutesLater,
        int expected
    )
    {
        await using var host = new Host();
        await host.InitializeAsync();
        await host.EnqueueSlowAsync(1);
        await host.DrainAsync(late: 1);

        host.Clock.Advance(TimeSpan.FromMinutes(1 + minutesLater));
        await host.EnqueueSlowAsync(2);
        await host.DrainAsync(late: 1);

        Assert.Equal(expected, await host.WaitAsync("news"));
    }

    // Two of one text side by side: the slow one is sent and sets a hold, and
    // the other runs out of time after it.
    [Fact]
    public async Task ATimeoutCountsNextToASlowOneThatEnds()
    {
        await using ServiceProvider provider =
            new ServiceCollection().BuildServiceProvider();
        var time = new TestClock(MailOutboxFixture.Start);
        var timers = new HeldTimers(time);
        var renderings = new MailRenderings(
            provider.GetRequiredService<IServiceScopeFactory>(),
            timers,
            NullLogger.Instance
        );
        var minutes = new List<double>();
        for (int round = 0; round < 3; round++)
        {
            var started = new TaskCompletionSource();
            Task stuck = renderings.RunAsync(
                Entry(0),
                false,
                async (_, token) =>
                {
                    started.SetResult();
                    await Task.Delay(Timeout.Infinite, token);
                    throw new InvalidOperationException();
                },
                default
            );
            await started.Task.WaitAsync(Guard);
            await renderings.RunAsync(
                Entry(0),
                false,
                (_, _) =>
                {
                    time.Advance(TimeSpan.FromSeconds(6));
                    return Task.FromResult(
                        new MailOutboxRendering(
                            new("en", null, "Hi", "Hello", null),
                            []
                        )
                    );
                },
                default
            );
            await timers.FireAsync(Limit);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                stuck
            );
            var wait = TimeSpan.FromTicks(
                renderings.Wait(Entry(0))!.Value - time.GetUtcNow().UtcTicks
            );
            minutes.Add(wait.TotalMinutes);
            time.Advance(wait);
        }

        Assert.Equal([1, 2, 4], minutes);
    }

    [Fact]
    public async Task ATextTooManyReplacesTheOneWhoseWaitEndsFirst()
    {
        await using ServiceProvider provider =
            new ServiceCollection().BuildServiceProvider();
        var time = new TestClock(MailOutboxFixture.Start);
        var renderings = new MailRenderings(
            provider.GetRequiredService<IServiceScopeFactory>(),
            new InstantLimit(time),
            NullLogger.Instance
        );
        async Task RunAsync(int index) =>
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                renderings.RunAsync(
                    Entry(index),
                    false,
                    async (_, token) =>
                    {
                        await Task.Delay(Timeout.Infinite, token);
                        throw new InvalidOperationException();
                    },
                    default
                )
            );

        await RunAsync(0);
        time.Advance(TimeSpan.FromSeconds(1));
        for (int index = 1; index < 1024; index++)
        {
            await RunAsync(index);
        }
        Assert.NotNull(renderings.Wait(Entry(0)));
        await RunAsync(1024);

        Assert.Null(renderings.Wait(Entry(0)));
        Assert.NotNull(renderings.Wait(Entry(1)));
        Assert.NotNull(renderings.Wait(Entry(1024)));
    }

    private static MailOutboxEntry Entry(int index) =>
        new(
            Guid.NewGuid(),
            "qa",
            "template" + index.ToString(CultureInfo.InvariantCulture),
            "ada@example.test",
            null,
            null,
            "id",
            MailOutboxState.Leased,
            1,
            null,
            "customer-a",
            MailOutboxFixture.Start
        );

    // The limit of a rendering ends at once.
    private sealed class InstantLimit(TimeProvider time) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => time.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) => System.CreateTimer(callback, state, TimeSpan.Zero, period);
    }

    private sealed class Host : IAsyncDisposable
    {
        private readonly MailOutboxFixture _fixture = new();
        private readonly HeldTimers _timers;
        private readonly ServiceProvider _provider;

        public TestClock Clock => _fixture.Clock;

        public RecordingTransport Transport { get; } = new();

        public RecordingConnectedTransport Connected { get; } = new();

        public SlowTexts Texts { get; } = new();

        public LogLines Logs { get; } = new();

        public Host(
            Action<MailOutboxOptions>? configure = null,
            Action<IServiceCollection>? extra = null,
            bool previews = false
        )
        {
            _timers = new(_fixture.Clock);
            Texts.Clock = _fixture.Clock;
            _provider = _fixture.Services(
                Transport,
                configure,
                services =>
                {
                    services.AddSingleton<TimeProvider>(_timers);
                    services.AddSingleton<ILoggerProvider>(Logs);
                    services.AddSingleton<IConnectedMailTransport>(Connected);
                    services.AddSingleton(Texts);
                    services.AddSingleton<ITemplateRenderer>(Texts);
                    services.AddSingleton<
                        IMailOutboxVariantResolver,
                        Customer
                    >();
                    services.AddTasselliMailTemplateVariants<CustomerTexts>();
                    extra?.Invoke(services);
                },
                options => options.Enabled = previews
            );
        }

        public async Task InitializeAsync()
        {
            await _fixture.InitializeAsync();
            await _fixture.SeedTemplatesAsync();
        }

        public Task<MailTemplate?> SaveAsync(
            string key,
            string text,
            string locale = "en",
            TemplateOutputKind kind = TemplateOutputKind.Html
        ) =>
            new EfMailTemplateStore<MailOutboxContext>(_fixture).SaveAsync(
                "qa",
                key,
                locale,
                new("Hello", text) { HtmlKind = kind },
                null,
                MailOutboxFixture.Start,
                default
            );

        // News with the text of customer a, each item with its own Context.
        public async Task EnqueueSlowAsync(int count)
        {
            for (int index = 0; index < count; index++)
            {
                await EnqueueAsync(
                    "ada@example.test",
                    "news",
                    "customer-a:" + index
                );
            }
        }

        public async Task<Guid> EnqueueAsync(
            string recipient,
            string key = "welcome",
            string? context = null,
            string? locale = null,
            string? sender = null,
            string name = "Ada"
        ) =>
            (
                await _provider
                    .GetRequiredService<IMailOutbox>()
                    .EnqueueAndSaveAsync(
                        MailOutboxFixture.Item(
                            recipient,
                            key,
                            new { Name = name }
                        ) with
                        {
                            Context = context,
                            Locale = locale,
                            Sender = sender,
                        }
                    )
            ).ItemId;

        public Task<int> DispatchAsync() =>
            _provider
                .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
                .DispatchOnceAsync();

        // Batches until nothing is due, in which exactly so many renderings
        // run out of time, one after the other or all together.
        public async Task DrainAsync(int late = 0, bool together = false)
        {
            var pass = Task.Run(async () =>
            {
                while (await DispatchAsync() > 0) { }
            });
            int each = together ? late : 1;
            for (int done = 0; done < late; done += each)
            {
                for (int index = 0; index < each; index++)
                {
                    await Texts.StartedAsync();
                }
                for (int index = 0; index < each; index++)
                {
                    await _timers.FireAsync(Limit);
                }
            }
            await pass.WaitAsync(Guard);
        }

        public async Task<MailOutboxRecord[]> RowsAsync(string key)
        {
            await using MailOutboxContext context = _fixture.CreateDbContext();
            return await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .Where(row => row.TemplateKey == key)
                .ToArrayAsync();
        }

        // The minutes that every waiting item with this template still waits.
        public async Task<double> WaitAsync(string key) =>
            TimeSpan
                .FromTicks(
                    Assert.Single(
                        (await RowsAsync(key))
                            .Where(row => row.State == MailOutboxState.Pending)
                            .Select(row => row.DueUtcTicks)
                            .Distinct()
                    ) - Clock.GetUtcNow().UtcTicks
                )
                .TotalMinutes;

        public string[] Warnings() =>
            [
                .. Logs.Lines.Where(line =>
                    line.StartsWith("Mail template", StringComparison.Ordinal)
                ),
            ];

        public async ValueTask DisposeAsync()
        {
            Texts.Dispose();
            await _provider.DisposeAsync();
            await _fixture.DisposeAsync();
        }
    }

    // Returns each source as it is. A slow one takes a time on the clock of the
    // test, or never ends by itself.
    private sealed class SlowTexts : ITemplateRenderer, IDisposable
    {
        private readonly SemaphoreSlim _started = new(0);
        private readonly TaskCompletionSource _gate = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private int _slow;

        public TestClock? Clock { get; set; }

        public Func<string, JsonElement, bool> IsSlow { get; set; } =
            (source, _) => source.StartsWith("slow", StringComparison.Ordinal);

        public TimeSpan? Takes { get; set; }

        public bool Fails { get; set; }

        public bool Fast { get; set; }

        public bool IgnoresItsToken { get; set; }

        public int Slow => Volatile.Read(ref _slow);

        public async Task StartedAsync() =>
            Assert.True(await _started.WaitAsync(Guard));

        public async Task<string> RenderAsync(
            string source,
            JsonElement data,
            TemplateOutputKind kind,
            CancellationToken cancellationToken = default
        )
        {
            if (!Fast && IsSlow(source, data))
            {
                Interlocked.Increment(ref _slow);
                if (Takes is { } time)
                {
                    Clock!.Advance(time);
                    return Fails ? throw new FormatException() : source;
                }
                _started.Release();
                if (IgnoresItsToken)
                {
                    await _gate.Task;
                }
                else
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
            }
            return source;
        }

        public void Dispose() => _gate.TrySetResult();
    }

    private sealed class Customer : IMailOutboxVariantResolver
    {
        public MailTemplateVariant? Resolve(MailOutboxEntry entry) =>
            entry.Context is { } context ? new(context.Split(':')[0]) : null;
    }

    // Customer a has a slow text, customer b a normal one, the others none.
    private sealed class CustomerTexts : IMailTemplateVariants
    {
        public Task<IReadOnlyList<MailTemplate>> ReadAsync(
            string appId,
            string key,
            IReadOnlyList<string> locales,
            MailTemplateVariant variant,
            CancellationToken cancellationToken
        )
        {
            string? text = variant.Value switch
            {
                "customer-a" => "slow",
                "customer-b" => "Hello from b",
                _ => null,
            };
            MailTemplate[] found = [];
            if (text is not null)
            {
                var content = new MailTemplateContent("Hello", text);
                found =
                [
                    new(
                        appId,
                        key,
                        "en",
                        content,
                        content.ComputeRevision(),
                        MailOutboxFixture.Start
                    ),
                ];
            }
            return Task.FromResult<IReadOnlyList<MailTemplate>>(found);
        }
    }

    private sealed class FallbackRenderer(TemplateMailOutboxRenderer templates)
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
            try
            {
                return await templates.RenderAsync(
                    entry,
                    model,
                    locale,
                    itemImages,
                    cancellationToken
                );
            }
            catch (Exception)
            {
                return new(new("en", null, "Hi", "Fallback", null), []);
            }
        }
    }

    // The common layout around the text of the customer in the Context, which it
    // names as a variant or chooses itself.
    private sealed class LayoutRenderer(
        LocalizedMailTemplates templates,
        bool variant
    ) : IMailOutboxRenderer
    {
        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            string customer = entry.Context?.Split(':')[0] ?? "none";
            var content = new MailTemplateContent(
                "Hello",
                customer == "customer-a" ? "slow" : "Hello"
            );
            LocalizedMail mail = variant
                ? await templates.RenderAsync(
                    entry.AppId,
                    entry.TemplateKey,
                    locale,
                    model,
                    new MailTemplateVariant(customer),
                    cancellationToken
                )
                : await templates.RenderAsync(
                    new MailTemplate(
                        entry.AppId,
                        entry.TemplateKey,
                        "en",
                        content,
                        content.ComputeRevision(),
                        MailOutboxFixture.Start
                    ),
                    model,
                    cancellationToken
                );
            mail = await templates.ApplyLayoutAsync(
                mail,
                entry.AppId,
                "frame",
                model,
                cancellationToken
            );
            return new(mail, []);
        }
    }

    // Slow for a Context that says so and, with a record of the items, for the
    // second rendering of each.
    private sealed class HostRenderer(
        SlowTexts texts,
        ConcurrentDictionary<Guid, bool>? seen = null
    ) : IMailOutboxRenderer
    {
        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            bool again = seen?.TryAdd(entry.Id, true) == false;
            string text = await texts.RenderAsync(
                again ? "slow" : entry.Context ?? "Hello",
                model,
                TemplateOutputKind.Text,
                cancellationToken
            );
            return new(new("en", null, "Hi", text, null), []);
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
