using System.Collections.Concurrent;
using System.Data.Common;
using System.Net;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

// One sender never holds every place of the dispatcher while others have mail.
public sealed class MailOutboxSenderShareTests
{
    [Fact]
    public Task ALongBacklogOfOneSenderLeavesPlacesToTheOthers() =>
        BacklogAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALongBacklogOfOneSenderLeavesPlacesToTheOthers() =>
        BacklogAsync(true);

    // Each read finds only the next long backlog, so the reads go on until they
    // reach the last sender.
    [Fact]
    public async Task SeveralLongBacklogsLeaveAPlaceToTheSenderBehindThem()
    {
        await using var fixture = new MailOutboxFixture();
        var connected = new SenderTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected
        );
        await EnqueueAsync(fixture, provider, 35, "first");
        await EnqueueAsync(fixture, provider, 35, "second");
        await EnqueueAsync(fixture, provider, 35, "third");
        await EnqueueAsync(fixture, provider, 1, "box");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        Assert.Equal(1, connected.Count("box"));
        foreach (string sender in new[] { "first", "second", "third" })
        {
            Assert.Equal(3, connected.Count(sender));
        }
    }

    // The senders of a batch take turns, so a slow one never goes first with
    // all of its mail.
    [Fact]
    public async Task TheSendersOfABatchTakeTurns()
    {
        await using var fixture = new MailOutboxFixture();
        var connected = new SenderTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected
        );
        await EnqueueAsync(fixture, provider, 6, "busy");
        await EnqueueAsync(fixture, provider, 3, "box");

        Assert.Equal(9, (await BatchAsync(provider)).Claimed);

        string[] sent = [.. connected.Sent];
        foreach (string[] pair in sent.Take(6).Chunk(2))
        {
            Assert.Equal(["box", "busy"], pair.Order(StringComparer.Ordinal));
        }
        Assert.Equal(["busy", "busy", "busy"], sent[6..]);
    }

    // A share is what others need: alone, a sender has the whole batch.
    [Fact]
    public async Task ASenderAloneFillsTheBatch()
    {
        await using var fixture = new MailOutboxFixture();
        var connected = new SenderTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected
        );
        await EnqueueAsync(fixture, provider, 40, "busy");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        Assert.Equal(10, connected.Sent.Count);
    }

    [Fact]
    public async Task ALaneKeepsItsPlacesAndSharesThemBetweenSenders()
    {
        await using var fixture = new MailOutboxFixture();
        var connected = new SenderTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected,
            configure: options =>
                options.Lanes.Add(
                    new() { TemplateKeys = { "reset" }, Reserved = 3 }
                )
        );
        await EnqueueAsync(fixture, provider, 40, "busy", "reset");
        await EnqueueAsync(fixture, provider, 40, "busy");
        await EnqueueAsync(fixture, provider, 1, "box", "reset");
        await EnqueueAsync(fixture, provider, 1, "desk");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        Assert.Equal(1, connected.Count("box"));
        Assert.Equal(1, connected.Count("desk"));
        Assert.Equal(
            [true, true, true, false, false, false, false, false, false, false],
            connected.Mail.Select(mail =>
                mail.Subject.StartsWith("Reset", StringComparison.Ordinal)
            )
        );
    }

    // Many old items of a paused sender are not read, so they cannot hide the
    // items that can go.
    [Theory]
    [InlineData("slow", false)]
    [InlineData("slow", true)]
    [InlineData(null, false)]
    [InlineData(null, true)]
    public Task TheBacklogOfAPausedSenderHidesNothing(
        string? sender,
        bool timeouts
    ) => PausedBacklogAsync(false, sender, timeouts);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTheBacklogOfAPausedSenderHidesNothing()
    {
        await PausedBacklogAsync(true, "slow", true);
        await PausedBacklogAsync(true, null, false);
    }

    // The worker's own limit counts like a timeout the transport reports.
    [Theory]
    [InlineData(TimeoutKind.Limit)]
    [InlineData(TimeoutKind.Exception)]
    [InlineData(TimeoutKind.Diagnostics)]
    public async Task ThreeTimeoutsInARowPauseTheSender(TimeoutKind kind)
    {
        await using var fixture = new MailOutboxFixture();
        var connected = new SenderTransport
        {
            Behavior = (sender, token) =>
                sender == "slow" ? TimeOutAsync(kind, token) : null,
        };
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected,
            configure: options =>
                options.SubmitTimeout = TimeSpan.FromSeconds(5),
            extra: services =>
                services.AddSingleton<TimeProvider>(
                    new ShortTimers(fixture.Clock, TimeSpan.FromSeconds(5))
                )
        );
        await EnqueueAsync(fixture, provider, 6, "slow");
        await EnqueueAsync(fixture, provider, 4, "box");

        await BatchAsync(provider);

        Assert.Equal(3, connected.Count("slow"));
        Assert.Equal(4, connected.Count("box"));
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord[] untouched = await context
            .Set<MailOutboxRecord>()
            .Where(row => row.Sender == "slow" && row.Attempts == 0)
            .ToArrayAsync();
        Assert.Equal(3, untouched.Length);
        Assert.All(untouched, row =>
        {
            Assert.Equal(MailOutboxState.Pending, row.State);
            Assert.Null(row.LastError);
        });
    }

    // The transport gives up before the worker does, with an error of its own.
    [Fact]
    public async Task AServerThatNeverAnswersIsLeftAloneAfterThreeSends()
    {
        await using var fixture = new MailOutboxFixture();
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            new SenderTransport(),
            extra: services =>
                services.AddSingleton<IMailTransport>(
                    new SmtpMailTransport(
                        Options.Create(
                            new SmtpOptions
                            {
                                Host = "127.0.0.1",
                                Port = ((IPEndPoint)server.LocalEndpoint).Port,
                                TimeoutMilliseconds = 1000,
                            }
                        ),
                        fixture.Clock
                    )
                )
        );
        await EnqueueAsync(fixture, provider, 6, null);

        await BatchAsync(provider);

        await using MailOutboxContext context = fixture.CreateDbContext();
        int[] attempts = await context
            .Set<MailOutboxRecord>()
            .Select(row => row.Attempts)
            .OrderBy(count => count)
            .ToArrayAsync();
        Assert.Equal([0, 0, 0, 1, 1, 1], attempts);
    }

    // Each timeout after the pause makes the next one longer, up to five
    // minutes; a mail that goes through starts the count again.
    [Fact]
    public async Task ThePauseGrowsUntilAMailGoesThrough()
    {
        await using var fixture = new MailOutboxFixture();
        bool slow = true;
        var connected = new SenderTransport
        {
            Behavior = (_, _) => slow ? throw new TimeoutException() : null,
        };
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected,
            configure: options => options.BatchSize = 1
        );
        await EnqueueAsync(fixture, provider, 30, "slow");
        async Task<int> SendsAsync(int batches)
        {
            int before = connected.Sent.Count;
            for (int index = 0; index < batches; index++)
            {
                await BatchAsync(provider);
            }
            return connected.Sent.Count - before;
        }

        Assert.Equal(3, await SendsAsync(5));
        foreach (int seconds in new[] { 30, 60, 120, 240, 300, 300 })
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(seconds - 1));
            Assert.Equal(0, await SendsAsync(1));
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.Equal(1, await SendsAsync(3));
        }
        slow = false;
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(2, await SendsAsync(2));
        slow = true;
        Assert.Equal(3, await SendsAsync(5));
    }

    // Two timeouts and a refusal are not three timeouts in a row.
    [Fact]
    public async Task AnAnswerBetweenTimeoutsStartsTheCountAgain()
    {
        await using var fixture = new MailOutboxFixture();
        int sends = 0;
        var connected = new SenderTransport
        {
            Behavior = (_, _) =>
                Interlocked.Increment(ref sends) % 3 == 0
                    ? throw new MailSubmissionException(MailFailure.Rejected)
                    : throw new TimeoutException(),
        };
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected
        );
        await EnqueueAsync(fixture, provider, 9, "box");

        await BatchAsync(provider);

        Assert.Equal(9, connected.Sent.Count);
    }

    // The pause a provider asked for is never cut short by a later timeout.
    [Fact]
    public void AShorterPauseNeverReplacesALongerOne()
    {
        var pauses = new MailSenderPauses();
        pauses.Hold(1, "box", 100);
        pauses.Hold(1, "box", 50);
        pauses.Hold(null, null, 40);

        Assert.Equal(100, pauses.Until(1, "box", 60));
        Assert.Null(pauses.Until(2, "box", 0));
        Assert.Equal(40, pauses.Until(2, null, 0));
        Assert.Null(pauses.Until(1, "box", 100));
    }

    [Fact]
    public async Task TheReadsWithoutSomeSendersSearchTheDueIndex()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        await context.Database.OpenConnectionAsync();
        await using DbCommand explain = Reads(context, true, ["a", "b", "c"])
            .CreateDbCommand();
#pragma warning disable CA2100 // The text EF Core made for the query.
        explain.CommandText = "EXPLAIN QUERY PLAN " + explain.CommandText;
#pragma warning restore CA2100
        await using DbDataReader reader = await explain.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Contains(
            "INDEX IX_mail_outbox_State_DueUtcTicks (State=? AND DueUtcTicks<?)",
            reader.GetString(3),
            StringComparison.Ordinal
        );
    }

    // Senders are plain parameters, a row without one stays, and a read that
    // leaves nobody out is the read it always was.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheReadsWithoutSomeSendersTranslateOnBothServers(bool sqlServer)
    {
        var builder = new DbContextOptionsBuilder<MailOutboxContext>();
        using var context = new MailOutboxContext(
            (
                sqlServer
                    ? builder.UseSqlServer(
                        "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                    )
                    : builder.UseNpgsql(
                        "Host=postgres.invalid;Database=tasselli"
                    )
            ).Options
        );
        string Sql(bool system, params string[] connections) =>
            Reads(context, system, connections)
                .ToQueryString()
                .Replace("[", "", StringComparison.Ordinal)
                .Replace("]", "", StringComparison.Ordinal)
                .Replace("\"", "", StringComparison.Ordinal);

        string all = Sql(false);
        string named = Sql(false, "a", "b");
        string both = Sql(true, "a");

        Assert.DoesNotContain("m.Sender <>", all, StringComparison.Ordinal);
        Assert.DoesNotContain("m.Sender IS", all, StringComparison.Ordinal);
        Assert.Matches(
            @"m\.Sender IS NULL OR \(m\.Sender <> @\w+ AND m\.Sender <> @\w+\)",
            named
        );
        Assert.Contains("m.Sender IS NOT NULL", both, StringComparison.Ordinal);
        Assert.Matches(@"m\.Sender <> @\w+", both);
        foreach (string sql in new[] { all, named, both })
        {
            Assert.DoesNotContain("json", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("ANY", sql, StringComparison.Ordinal);
        }
    }

    private static IQueryable<MailOutboxCandidate> Reads(
        MailOutboxContext context,
        bool system,
        string[] connections
    ) =>
        MailOutboxWorker.Due(
            MailOutboxWorker.Without(
                context.Set<MailOutboxRecord>(),
                system,
                connections
            ),
            new MailOutboxShare(null, 10),
            1,
            30
        );

    private static async Task BacklogAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        var connected = new SenderTransport();
        var system = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected,
            system
        );
        await EnqueueAsync(fixture, provider, 40, "busy");
        await EnqueueAsync(fixture, provider, 2, "box");
        await EnqueueAsync(fixture, provider, 1, null);

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        Assert.Equal(2, connected.Count("box"));
        Assert.Equal(7, connected.Count("busy"));
        Assert.Single(system.Sent);
    }

    private static async Task PausedBacklogAsync(
        bool postgres,
        string? sender,
        bool timeouts
    )
    {
        await using var fixture = new MailOutboxFixture(postgres);
        Exception error = timeouts
            ? new TimeoutException()
            : new MailSubmissionException(MailFailure.Throttled, null, 429);
        var connected = new SenderTransport
        {
            Behavior = (name, _) => name == sender ? throw error : null,
        };
        var system = new RecordingTransport
        {
            Behavior = (mail, _) =>
                sender is null
                    ? throw error
                    : Task.FromResult(
                        new MailSubmission(
                            mail.MessageId,
                            DateTimeOffset.UnixEpoch
                        )
                    ),
        };
        await using ServiceProvider provider = await StartAsync(
            fixture,
            connected,
            system
        );
        await EnqueueAsync(fixture, provider, 50, sender);
        await BatchAsync(provider);
        int tried = sender is null
            ? system.Sent.Count
            : connected.Count(sender);
        Assert.Equal(timeouts ? 3 : 1, tried);
        await EnqueueAsync(fixture, provider, 2, "box");
        if (sender is not null)
        {
            await EnqueueAsync(fixture, provider, 1, null);
        }

        await BatchAsync(provider);

        Assert.Equal(2, connected.Count("box"));
        if (sender is not null)
        {
            Assert.Equal(tried, connected.Count(sender));
            Assert.Single(system.Sent);
        }
        else
        {
            Assert.Equal(tried, system.Sent.Count);
        }
    }

    private static async Task<MailSubmission> TimeOutAsync(
        TimeoutKind kind,
        CancellationToken token
    )
    {
        if (kind == TimeoutKind.Limit)
        {
            await Task.Delay(Timeout.Infinite, token);
        }
        throw kind == TimeoutKind.Diagnostics
            ? new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(MailTransportCause.Timeout),
            }
            : new TimeoutException();
    }

    private static async Task<ServiceProvider> StartAsync(
        MailOutboxFixture fixture,
        SenderTransport connected,
        RecordingTransport? system = null,
        Action<MailOutboxOptions>? configure = null,
        Action<IServiceCollection>? extra = null
    )
    {
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        return fixture.Services(
            system ?? new RecordingTransport(),
            configure,
            services =>
            {
                services.AddSingleton<IConnectedMailTransport>(connected);
                extra?.Invoke(services);
            }
        );
    }

    // A second after the items before, so the later ones are due later.
    private static async Task EnqueueAsync(
        MailOutboxFixture fixture,
        ServiceProvider provider,
        int count,
        string? sender,
        string template = "welcome"
    )
    {
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        for (int index = 0; index < count; index++)
        {
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(
                    key: template,
                    model: new
                    {
                        Name = "Ada",
                        ResetUrl = "https://app.test/reset",
                        Code = "123456",
                        Note = "",
                    }
                ) with
                {
                    Sender = sender,
                }
            );
        }
    }

    private static Task<MailOutboxPass> BatchAsync(ServiceProvider provider) =>
        provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .HostedBatchAsync();

    public enum TimeoutKind
    {
        Limit,
        Exception,
        Diagnostics,
    }

    // Records the connection of every send, accepted or not, in order.
    private sealed class SenderTransport : IConnectedMailTransport
    {
        public ConcurrentQueue<string> Sent { get; } = new();

        public ConcurrentQueue<(string Sender, string Subject)> Mail { get; } =
            new();

        // Returns null to accept the mail.
        public Func<
            string,
            CancellationToken,
            Task<MailSubmission>?
        >? Behavior { get; init; }

        public int Count(string sender) => Sent.Count(name => name == sender);

        public Task<MailSubmission> SubmitAsync(
            string connectionId,
            short? databaseIndex,
            OutgoingMail message,
            CancellationToken cancellationToken = default
        )
        {
            Sent.Enqueue(connectionId);
            Mail.Enqueue((connectionId, message.Subject));
            return Behavior?.Invoke(connectionId, cancellationToken)
                ?? Task.FromResult(
                    new MailSubmission(
                        message.MessageId,
                        DateTimeOffset.UnixEpoch
                    )
                );
        }
    }

    // The fixture's time, with timers of one length that end at once.
    private sealed class ShortTimers(TimeProvider time, TimeSpan due)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => time.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            base.CreateTimer(
                callback,
                state,
                dueTime == due ? TimeSpan.FromMilliseconds(20) : dueTime,
                period
            );
    }
}
