using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class MailTenantOutboxTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(30);

    [Fact]
    public Task SqliteAPassSendsOneBoundedBatchOfOneDatabase() =>
        BatchAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPassSendsOneBoundedBatchOfOneDatabase() =>
        BatchAsync(true);

    [Fact]
    public Task SqliteTwoNodesShareOneTenantDatabaseWithoutDoubleSends() =>
        TwoNodesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoNodesShareOneTenantDatabaseWithoutDoubleSends() =>
        TwoNodesAsync(true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EachTenantIsSentInItsFrameAndASuspendedOneWaits(
        bool catalog
    )
    {
        await using var fixture = new MailTenantFixture(3, catalog: catalog);
        await fixture.InitializeAsync();
        FakeTenantRouter router = fixture.Router;
        var frames = new ConcurrentDictionary<string, short?>();
        var transport = new RecordingTransport
        {
            Behavior = (mail, _) =>
            {
                frames[mail.To[0]] = router.Current;
                return Task.FromResult(
                    new MailSubmission(mail.MessageId, DateTimeOffset.UnixEpoch)
                );
            },
        };
        await using ServiceProvider provider = fixture.Services(transport);
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        for (int index = 0; index < 3; index++)
        {
            await outbox
                .For(fixture.Database(index))
                .EnqueueAndSaveAsync(
                    MailTenantFixture.Item($"u{index}@example.test")
                );
        }
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        async Task PassAsync() =>
            await Task.WhenAll(await dispatcher.Passes.StartDueAsync(default))
                .WaitAsync(Wait);
        await fixture.SuspendAsync(1);
        router.Openings.Clear();

        await PassAsync();
        Assert.Equal(
            [("u0@example.test", null), ("u2@example.test", (short?)2)],
            frames
                .Select(item => (item.Key, item.Value))
                .OrderBy(item => item.Key, StringComparer.Ordinal)
        );
        Assert.DoesNotContain((short)1, router.Opened);
        Assert.Equal(
            MailOutboxState.Pending,
            Assert.Single(await fixture.RowsAsync(1)).State
        );

        router.Openings.Clear();
        await fixture.ResumeAsync(1);
        dispatcher.Passes.Hint(1);
        await PassAsync();
        Assert.Equal((short?)1, frames["u1@example.test"]);
        Assert.NotEmpty(router.Openings);
        Assert.All(
            router.Openings.Where(opening => opening.Index == 1),
            opening => Assert.Equal((short?)1, opening.Frame)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATenantThatCannotBeUsedStopsNoOther(bool catalog)
    {
        await using var fixture = new MailTenantFixture(3, catalog: catalog);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        for (int index = 0; index < 3; index++)
        {
            await outbox
                .For(fixture.Database(index))
                .EnqueueAndSaveAsync(
                    MailTenantFixture.Item($"u{index}@example.test")
                );
        }
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await fixture.BreakAsync(1);

        await Task.WhenAll(await dispatcher.Passes.StartDueAsync(default))
            .WaitAsync(Wait);

        Assert.Equal(
            MailOutboxState.Pending,
            Assert.Single(await fixture.RowsAsync(1)).State
        );
        foreach (int index in new[] { 0, 2 })
        {
            Assert.NotEqual(
                MailOutboxState.Pending,
                Assert.Single(await fixture.RowsAsync(index)).State
            );
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ErasureRunsInTheFrameOfEachDatabaseASuspendedOneIncluded(
        bool catalog
    )
    {
        await using var fixture = new MailTenantFixture(4, catalog: catalog);
        await fixture.InitializeAsync();
        FakeTenantRouter router = fixture.Router;
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services => services.AddTasselliTenantMailErasure()
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        const string subject = "erase.me@example.invalid";
        for (int index = 0; index < 4; index++)
        {
            await outbox
                .For(fixture.Database(index))
                .EnqueueAndSaveAsync(MailTenantFixture.Item(subject));
        }
        await fixture.SuspendAsync(2);
        await fixture.BreakAsync(1);
        router.Openings.Clear();

        ImmutableArray<SubjectErasureStoreReport> reports = await provider
            .GetServices<ISubjectErasureStore>()
            .Single()
            .EraseAsync(Erase(subject), default);

        Assert.Equal(
            [
                SubjectErasureOutcome.Done,
                SubjectErasureOutcome.Failed,
                SubjectErasureOutcome.Done,
                SubjectErasureOutcome.Done,
            ],
            reports.Select(report => report.Outcome)
        );
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            reports[1].ErrorCode
        );
        Assert.Equal<short>([0, 2, 3], router.Opened.Distinct().Order());
        Assert.All(router.Openings, opening =>
            Assert.Equal(
                opening.Index == 0 ? null : opening.Index,
                opening.Frame
            )
        );
        Assert.Single(await fixture.RowsAsync(1));
        Assert.Empty(await fixture.RowsAsync(2));
        Assert.Empty(await fixture.RowsAsync(3));
    }

    [Fact]
    public async Task APassSweepsExpiredSubmissionsOnlyEveryThirtySecondsPerDatabase()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        async Task<Guid> ExpiredSubmittingAsync(int index, string recipient)
        {
            MailEnqueueResult added = await outbox
                .For(fixture.Database(index))
                .EnqueueAndSaveAsync(MailTenantFixture.Item(recipient));
            await using DbContext context = await fixture.Router.OpenAsync(
                fixture.Database(index),
                TenantDatabaseAccess.Application,
                default
            );
            Guid id = added.ItemId;
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            MailOutboxState.Submitting
                        )
                        .SetProperty(row => row.Attempts, 1)
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(row => row.LeaseExpiresUtcTicks, 1L)
                );
            return id;
        }
        async Task<MailOutboxState> StateAsync(int index, Guid id) =>
            (await fixture.RowsAsync(index)).Single(row => row.Id == id).State;
        Guid first = await ExpiredSubmittingAsync(1, "a@example.test");

        await dispatcher.PassAsync(fixture.Database(1), default);

        Assert.Equal(
            MailOutboxState.UnknownOutcome,
            await StateAsync(1, first)
        );
        Guid second = await ExpiredSubmittingAsync(1, "b@example.test");
        Guid other = await ExpiredSubmittingAsync(2, "c@example.test");

        await dispatcher.PassAsync(fixture.Database(1), default);
        await dispatcher.PassAsync(fixture.Database(2), default);

        Assert.Equal(MailOutboxState.Submitting, await StateAsync(1, second));
        Assert.Equal(
            MailOutboxState.UnknownOutcome,
            await StateAsync(2, other)
        );
    }

    [Fact]
    public async Task ABacklogOfExpiredRowsIsRecoveredBeforeADatabaseGoesIdle()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services => services.AddSingleton<TimeProvider>(clock)
        );
        IMailOutbox outbox = provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(fixture.Database(1));
        for (int index = 0; index < 60; index++)
        {
            await outbox.EnqueueAndSaveAsync(MailTenantFixture.Item());
        }
        MailOutboxRecord[] rows = await fixture.RowsAsync(1);
        await using (
            DbContext context = await fixture.Router.OpenAsync(
                fixture.Database(1),
                TenantDatabaseAccess.Application,
                default
            )
        )
        {
            for (int index = 0; index < rows.Length; index++)
            {
                Guid id = rows[index].Id;
                MailOutboxState state =
                    index < 35
                        ? MailOutboxState.Leased
                        : MailOutboxState.Submitting;
                await context
                    .Set<MailOutboxRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(row => row.State, state)
                            .SetProperty(row => row.Attempts, 1)
                            .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                            .SetProperty(row => row.LeaseExpiresUtcTicks, 1L)
                    );
            }
        }
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();

        int passes = 0;
        while (await dispatcher.PassAsync(fixture.Database(1), default))
        {
            Assert.True(++passes < 20);
        }

        rows = await fixture.RowsAsync(1);
        Assert.Equal(35, transport.Sent.Count);
        Assert.Equal(
            25,
            rows.Count(row => row.State == MailOutboxState.UnknownOutcome)
        );
        Assert.Equal(
            35,
            rows.Count(row => row.State == MailOutboxState.Accepted)
        );
    }

    [Fact]
    public async Task ASweepAloneKeepsADatabasePassing()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        IMailOutbox outbox = provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(fixture.Database(1));
        for (int index = 0; index < 15; index++)
        {
            await outbox.EnqueueAndSaveAsync(MailTenantFixture.Item());
        }
        await using (
            DbContext context = await fixture.Router.OpenAsync(
                fixture.Database(1),
                TenantDatabaseAccess.Application,
                default
            )
        )
        {
            await context
                .Set<MailOutboxRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            MailOutboxState.Submitting
                        )
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(row => row.LeaseExpiresUtcTicks, 1L)
                );
        }
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();

        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.False(await dispatcher.PassAsync(fixture.Database(1), default));

        Assert.All(await fixture.RowsAsync(1), row =>
            Assert.Equal(MailOutboxState.UnknownOutcome, row.State)
        );
    }

    [Fact]
    public async Task TheDatabaseIndexReachesTheTransportTheSourceTheEntryAndTheClassifier()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var connected = new RecordingConnectedTransport();
        var source = new IndexedSource();
        var classifier = new CapturingClassifier();
        var renderer = new CapturingRenderer();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
            {
                services.AddSingleton<IConnectedMailTransport>(connected);
                services.AddSingleton<IMailAttachmentSource>(source);
                services.AddSingleton<IMailFailureClassifier>(classifier);
                services.AddScoped<IMailOutboxRenderer>(
                    provider => new CapturingRendererAdapter(
                        ActivatorUtilities.CreateInstance<TemplateMailOutboxRenderer>(
                            provider
                        ),
                        renderer
                    )
                );
            }
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        byte[] bytes = Bytes(40);
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item(sender: "c1") with
                {
                    Attachments = [Reference("a.csv", "r1", bytes)],
                }
            );
        await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(MailTenantFixture.Item(sender: "c1"));
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        source.Bytes = bytes;
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.True(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.Equal<short?>([1, 2], [.. connected.Databases.Order()]);
        Assert.Equal((short)1, Assert.Single(source.Requests).DatabaseIndex);
        Assert.Equal<short?>([1, 2], [.. renderer.Entries.Order()]);
        Assert.Equal<short?>([1, 2], [.. renderer.Ambient.Order()]);

        // A failing send reaches the classifier with the row's database.
        await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("cy@example.test", "c2")
            );
        connected.Behavior = _ =>
            throw new MailSubmissionException(MailFailure.Unavailable);
        await dispatcher.PassAsync(fixture.Database(2), default);
        MailFailureContext failure = Assert.Single(classifier.Contexts);
        Assert.Equal((short)2, failure.DatabaseIndex);
        Assert.Equal((short)2, failure.Item.DatabaseIndex);
    }

    [Fact]
    public async Task TheAmbientDatabaseIsClearedWhenTheItemEnds()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        var renderer = new CapturingRenderer();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddScoped<IMailOutboxRenderer>(
                    provider => new CapturingRendererAdapter(
                        ActivatorUtilities.CreateInstance<TemplateMailOutboxRenderer>(
                            provider
                        ),
                        renderer
                    )
                )
        );
        await provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(MailTenantFixture.Item());
        Assert.Null(MailDispatchContext.DatabaseIndex);
        await provider
            .GetRequiredService<MailOutboxTenantDispatcher>()
            .PassAsync(fixture.Database(1), default);
        Assert.Null(MailDispatchContext.DatabaseIndex);
        Assert.Equal((short)1, Assert.Single(renderer.Ambient));
        // A task started during the item and run after it reads null.
        renderer.Release();
        Assert.Null(await Assert.Single(renderer.Captured).WaitAsync(Wait));
    }

    [Fact]
    public async Task PausesHoldPerDatabaseAndSenderAndGloballyForTheSystemTransport()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var connected = new RecordingConnectedTransport
        {
            Behavior = index =>
                index == 1
                    ? throw new MailSubmissionException(MailFailure.Throttled)
                    : null,
        };
        var system = new RecordingTransport
        {
            Behavior = (mail, _) =>
                mail.To[0].Contains("slow", StringComparison.Ordinal)
                    ? throw new MailSubmissionException(MailFailure.Throttled)
                    : Task.FromResult(
                        new MailSubmission(
                            mail.MessageId,
                            DateTimeOffset.UnixEpoch
                        )
                    ),
        };
        await using ServiceProvider provider = fixture.Services(
            system,
            extra: services =>
            {
                services.AddSingleton<IConnectedMailTransport>(connected);
                services.AddSingleton<IMailFailureClassifier>(
                    new PausingClassifier()
                );
            }
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("a@example.test", "c1")
            );
        await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("b@example.test", "c1")
            );

        // Throttled in database 1 pauses connection c1 of database 1 only.
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Empty(connected.Sent);
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("c@example.test", "c1")
            );
        Assert.False(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.True(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.Equal<short?>([1, 2], [.. connected.Databases]);
        Assert.Single(connected.Sent);

        // A pause of the system transport holds every database.
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(MailTenantFixture.Item("slow@example.test"));
        await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(MailTenantFixture.Item("fast@example.test"));
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Single(system.Sent);
        Assert.False(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.Single(system.Sent);
    }

    // Three timeouts of a connection pause it in its own database only.
    [Fact]
    public async Task TimeoutsPauseAConnectionInItsOwnDatabase()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var connected = new RecordingConnectedTransport
        {
            Behavior = index =>
                index == 1 ? throw new TimeoutException() : null,
        };
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddSingleton<IConnectedMailTransport>(connected)
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        foreach (int database in new[] { 1, 2 })
        {
            for (int index = 0; index < 5; index++)
            {
                await outbox
                    .For(fixture.Database(database))
                    .EnqueueAndSaveAsync(
                        MailTenantFixture.Item("a@example.test", "c1")
                    );
            }
        }
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();

        await dispatcher.PassAsync(fixture.Database(1), default);
        await dispatcher.PassAsync(fixture.Database(2), default);

        Assert.Equal(3, connected.Databases.Count(index => index == 1));
        Assert.Equal(5, connected.Databases.Count(index => index == 2));
        Assert.Equal(5, connected.Sent.Count);
    }

    [Fact]
    public async Task APayloadWrittenAsAnotherDatabaseFailsInTheTenantDispatcher()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        fixture.IndexReported = index => (short)(index + 5);
        MailEnqueueResult queued = await provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item() with
                {
                    Attachments = [Csv("a.csv", 20)],
                }
            );
        await provider
            .GetRequiredService<MailOutboxTenantDispatcher>()
            .PassAsync(fixture.Database(1), default);
        Assert.Empty(transport.Sent);
        MailOutboxRecord row = Assert.Single(await fixture.RowsAsync(1));
        Assert.Equal(queued.ItemId, row.Id);
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal("PayloadUnreadable", row.LastError);
    }

    [Fact]
    public async Task TheTenantFacadeWritesAndReadsOneDatabaseOnly()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        MailEnqueueResult queued = await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(MailTenantFixture.Item());
        Assert.Empty(await fixture.RowsAsync(0));
        Assert.Empty(await fixture.RowsAsync(1));
        Assert.Equal(
            queued.ItemId,
            Assert.Single(await fixture.RowsAsync(2)).Id
        );
        var page = (OffsetPaginationRequest)
            PaginationParser.Parse(new(Page: 1, PageSize: 10)).Value;
        Assert.Single(
            (
                await outbox
                    .For(fixture.Database(2))
                    .QueryAsync(new MailOutboxFilter(), page)
            ).Items
        );
        Assert.Empty(
            (
                await outbox
                    .For(fixture.Database(1))
                    .QueryAsync(new MailOutboxFilter(), page)
            ).Items
        );
        Assert.False(
            await outbox.For(fixture.Database(1)).CancelAsync(queued.ItemId)
        );
        Assert.True(
            await outbox.For(fixture.Database(2)).CancelAsync(queued.ItemId)
        );
        Assert.Equal(
            MailOutboxState.Cancelled,
            Assert.Single(await fixture.RowsAsync(2)).State
        );
    }

    [Fact]
    public async Task AnUnmappedDatabaseIsSkippedAndTheOthersStillSend()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        fixture.Unmapped.Add(2);
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(MailTenantFixture.Item());
        // A database whose context maps no outbox is skipped, every time.
        Assert.False(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.False(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task ARouterFailureReachesThePassesInsteadOfMeaningUnmapped()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        fixture.Router.Broken.Add(1);
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider
                .GetRequiredService<MailOutboxTenantDispatcher>()
                .PassAsync(fixture.Database(1), default)
        );
    }

    [Fact]
    public async Task MaintenanceIsDuePerDatabaseOnTheClock()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            configure: options =>
            {
                options.CompletedRetention = TimeSpan.FromHours(1);
                options.MaintenanceInterval = TimeSpan.FromHours(2);
            },
            extra: services => services.AddSingleton<TimeProvider>(clock)
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(MailTenantFixture.Item());
        await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(MailTenantFixture.Item());

        // Database 1 is maintained at 0h, database 2 at 1h30.
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        clock.Advance(TimeSpan.FromMinutes(90));
        Assert.True(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.False(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Single(await fixture.RowsAsync(1));

        // At 2h05 database 1 is due again; database 2 is not due at 3h, with
        // a row old enough to purge, and is due at 3h35.
        clock.Advance(TimeSpan.FromMinutes(35));
        Assert.False(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Empty(await fixture.RowsAsync(1));
        clock.Advance(TimeSpan.FromMinutes(55));
        Assert.False(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.Single(await fixture.RowsAsync(2));
        clock.Advance(TimeSpan.FromMinutes(35));
        Assert.False(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.Empty(await fixture.RowsAsync(2));
    }

    [Fact]
    public async Task TheHostedLoopSendsPastAFailingAndABusyDatabase()
    {
        await using var fixture = new MailTenantFixture(4);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            configure: options => options.BatchSize = 1,
            tenant: options => options.DatabaseParallelism = 1
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        for (int item = 0; item < 20; item++)
        {
            await outbox
                .For(fixture.Database(1))
                .EnqueueAndSaveAsync(
                    MailTenantFixture.Item($"u{item}@example.test")
                );
        }
        MailEnqueueResult other = await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(MailTenantFixture.Item("other@example.test"));
        fixture.Router.Broken.Add(3);
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await dispatcher.StartAsync(default);
        try
        {
            await WaitAsync(() => transport.Sent.Count == 21);
        }
        finally
        {
            await dispatcher.StopAsync(default);
        }
        Assert.Contains((short)3, fixture.Router.Failed);
        // Database 2 is passed before database 1 reruns its found work.
        Assert.InRange(
            transport
                .Sent.Select(mail => mail.MessageId)
                .ToList()
                .IndexOf(other.MessageId),
            0,
            2
        );
    }

    [Fact]
    public async Task TheHostedLoopSendsAHintedRowAtOnce()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            configure: options =>
                options.PollInterval = TimeSpan.FromMinutes(5),
            tenant: options => options.IdleInterval = TimeSpan.FromMinutes(5)
        );
        fixture.Interceptors =
        [
            provider.GetRequiredService<MailOutboxWorkHintForwarder>(),
        ];
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await dispatcher.StartAsync(default);
        try
        {
            await WaitAsync(() =>
                fixture.Databases.All(database =>
                    fixture.Router.Opened.Contains(database.Index)
                )
            );
            // Without the hint the next pass is ten minutes away.
            MailEnqueueResult queued = await provider
                .GetRequiredService<ITenantMailOutbox>()
                .For(fixture.Database(2))
                .EnqueueAndSaveAsync(MailTenantFixture.Item());
            await WaitAsync(() => transport.Count(queued.MessageId) == 1);
        }
        finally
        {
            await dispatcher.StopAsync(default);
        }
    }

    [Fact]
    public async Task StartRefusesBothDispatchers()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        await using ServiceProvider both = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddTasselliMailOutboxDispatcher<MailOutboxContext>()
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartingAsync(both)
        );
        await using ServiceProvider tenant = fixture.Services(
            new RecordingTransport()
        );
        await StartingAsync(tenant);
        await using ServiceProvider single = fixture.Services(
            new RecordingTransport(),
            tenantDispatcher: false,
            extra: services =>
                services.AddTasselliMailOutboxDispatcher<MailOutboxContext>()
        );
        await StartingAsync(single);
    }

    [Fact]
    public async Task StartRefusesBothMailErasures()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        await using ServiceProvider both = fixture.Services(
            new RecordingTransport(),
            extra: services =>
            {
                services.AddTasselliMailErasure<MailOutboxContext>();
                services.AddTasselliTenantMailErasure();
            }
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartingAsync(both)
        );
        await using ServiceProvider tenant = fixture.Services(
            new RecordingTransport(),
            extra: services => services.AddTasselliTenantMailErasure()
        );
        await StartingAsync(tenant);
    }

    [Fact]
    public async Task StartRefusesTheTenantDispatcherWithTheSingleDatabaseErasure()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        await using ServiceProvider mixed = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddTasselliMailErasure<MailOutboxContext>()
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartingAsync(mixed)
        );
        await using ServiceProvider single = fixture.Services(
            new RecordingTransport(),
            tenantDispatcher: false,
            extra: services =>
            {
                services.AddTasselliMailOutboxDispatcher<MailOutboxContext>();
                services.AddTasselliMailErasure<MailOutboxContext>();
            }
        );
        await StartingAsync(single);
    }

    [Fact]
    public Task SqliteTenantErasureReportsOneEntryPerDatabase() =>
        ErasureAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTenantErasureReportsOneEntryPerDatabase() =>
        ErasureAsync(true);

    [Fact]
    public async Task TheMeterCountsWithoutTenantOrDatabaseTags()
    {
        await using var fixture = new MailTenantFixture(3);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailAttachmentSource>(
                    new IndexedSource()
                )
        );
        var measurements = new ConcurrentQueue<(string Name, string[] Tags)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == "Tasselli.Mailing")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
                measurements.Enqueue(
                    (
                        instrument.Name,
                        [
                            .. tags.ToArray()
                                .Select(tag => tag.Key + "=" + tag.Value),
                        ]
                    )
                )
        );
        listener.Start();
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        await outbox
            .For(fixture.Database(2))
            .EnqueueAndSaveAsync(MailTenantFixture.Item());
        byte[] bytes = Bytes(30);
        (
            (IndexedSource)provider.GetRequiredService<IMailAttachmentSource>()
        ).Bytes = bytes;
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("cy@example.test") with
                {
                    Attachments = [Reference("a.csv", "r1", bytes)],
                }
            );
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("di@example.test") with
                {
                    Attachments = [Reference("b.csv", "r2", Bytes(7))],
                }
            );
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();
        await dispatcher.PassAsync(fixture.Database(2), default);
        await dispatcher.PassAsync(fixture.Database(1), default);
        string[] names = [.. measurements.Select(m => m.Name).Distinct()];
        Assert.Contains("tasselli.mail.outbox.claimed", names);
        Assert.Contains("tasselli.mail.outbox.completed", names);
        Assert.Contains("tasselli.mail.attachments.resolved", names);
        Assert.Contains("tasselli.mail.attachments.bytes", names);
        Assert.Contains("tasselli.mail.attachments.failed", names);
        Assert.Contains(measurements, m =>
            m.Name == "tasselli.mail.outbox.completed"
            && m.Tags.SequenceEqual(["state=Accepted"])
        );
        Assert.Contains(measurements, m =>
            m.Name == "tasselli.mail.attachments.failed"
            && m.Tags.SequenceEqual(["reason=Mismatch"])
        );
        Assert.All(measurements, m =>
            Assert.DoesNotContain(m.Tags, tag =>
                tag.StartsWith("database", StringComparison.Ordinal)
                || tag.StartsWith("tenant", StringComparison.Ordinal)
                || tag.StartsWith("sender", StringComparison.Ordinal)
                || tag.Contains("example.test", StringComparison.Ordinal)
            )
        );
    }

    [Fact]
    public void TheTenantOptionsAreValidated()
    {
        var poll = TimeSpan.FromSeconds(5);
        Assert.True(new MailOutboxTenantDispatcherOptions().IsValid(poll));
        Assert.False(
            new MailOutboxTenantDispatcherOptions
            {
                DatabaseParallelism = 0,
            }.IsValid(poll)
        );
        Assert.False(
            new MailOutboxTenantDispatcherOptions
            {
                DatabaseParallelism = 257,
            }.IsValid(poll)
        );
        Assert.False(
            new MailOutboxTenantDispatcherOptions
            {
                IdleInterval = TimeSpan.FromSeconds(1),
            }.IsValid(poll)
        );
        Assert.False(
            new MailOutboxTenantDispatcherOptions
            {
                IdleInterval = TimeSpan.FromDays(2),
            }.IsValid(poll)
        );
    }

    private static async Task BatchAsync(bool server)
    {
        await using var fixture = new MailTenantFixture(3, server);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            options => options.BatchSize = 2
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        var ids = new Dictionary<int, List<string>>();
        for (int index = 0; index < 3; index++)
        {
            ids[index] = [];
            for (int item = 0; item < 3; item++)
            {
                MailEnqueueResult queued = await outbox
                    .For(fixture.Database(index))
                    .EnqueueAndSaveAsync(
                        MailTenantFixture.Item($"u{index}-{item}@example.test")
                    );
                ids[index].Add(queued.MessageId);
            }
        }
        MailOutboxTenantDispatcher dispatcher =
            provider.GetRequiredService<MailOutboxTenantDispatcher>();

        // One batch per pass: two of the three rows of database 1, none of the
        // others.
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Equal(2, transport.Sent.Count);
        Assert.All(transport.Sent, mail =>
            Assert.Contains(mail.MessageId, ids[1])
        );
        Assert.True(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.Equal(3, transport.Sent.Count);
        Assert.False(await dispatcher.PassAsync(fixture.Database(1), default));
        Assert.True(await dispatcher.PassAsync(fixture.Database(0), default));
        Assert.True(await dispatcher.PassAsync(fixture.Database(2), default));
        Assert.Equal(7, transport.Sent.Count);
        MailOutboxRecord[] last = await fixture.RowsAsync(2);
        Assert.Equal(
            2,
            last.Count(row => row.State == MailOutboxState.Accepted)
        );
        Assert.Single(last, row => row.State == MailOutboxState.Pending);
    }

    private static SubjectErasureScope Erase(string address) =>
        new(
            Guid.NewGuid(),
            "cloud",
            TestUserIds.Of("user-1").ToString("D"),
            AuthenticationRules.SubjectKey(
                new("cloud", TestUserIds.Of("user-1"))
            ),
            DateTimeOffset.UtcNow
        )
        {
            MailAddresses = [address],
        };

    private static async Task ErasureAsync(bool server)
    {
        await using var fixture = new MailTenantFixture(4, server);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services => services.AddTasselliTenantMailErasure()
        );
        ITenantMailOutbox outbox =
            provider.GetRequiredService<ITenantMailOutbox>();
        const string subject = "erase.me@example.invalid";
        foreach (int index in new[] { 0, 1, 2 })
        {
            await outbox
                .For(fixture.Database(index))
                .EnqueueAndSaveAsync(MailTenantFixture.Item(subject));
        }
        await outbox
            .For(fixture.Database(1))
            .EnqueueAndSaveAsync(
                MailTenantFixture.Item("keep@example.invalid")
            );
        ISubjectErasureStore store = Assert.Single(
            provider.GetServices<ISubjectErasureStore>()
        );
        SubjectErasureScope scope = Erase(subject);

        fixture.Router.Broken.Add(3);
        ImmutableArray<SubjectErasureStoreReport> reports =
            await store.EraseAsync(scope, default);
        Assert.Equal(
            ["mail:0", "mail:1", "mail:2", "mail:3"],
            reports.Select(r => r.Store)
        );
        Assert.All(reports, report =>
            Assert.Equal("tasselli.mail", report.Participant)
        );
        Assert.Equal(
            [
                SubjectErasureOutcome.Done,
                SubjectErasureOutcome.Done,
                SubjectErasureOutcome.Done,
                SubjectErasureOutcome.Failed,
            ],
            reports.Select(r => r.Outcome)
        );
        Assert.All(reports.Take(3), report => Assert.Equal(1, report.Deleted));
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            reports[3].ErrorCode
        );
        Assert.Empty(await fixture.RowsAsync(0));
        Assert.Equal(
            "keep@example.invalid",
            Assert.Single(await fixture.RowsAsync(1)).Recipient
        );
        Assert.Empty(await fixture.RowsAsync(2));
    }

    private static async Task TwoNodesAsync(bool server)
    {
        await using var fixture = new MailTenantFixture(2, server);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider first = fixture.Services(
            transport,
            options => options.BatchSize = 4
        );
        await using ServiceProvider second = fixture.Services(
            transport,
            options => options.BatchSize = 4
        );
        ITenantMailOutbox outbox =
            first.GetRequiredService<ITenantMailOutbox>();
        var ids = new List<string>();
        for (int item = 0; item < 24; item++)
        {
            ids.Add(
                (
                    await outbox
                        .For(fixture.Database(1))
                        .EnqueueAndSaveAsync(
                            MailTenantFixture.Item($"u{item}@example.test")
                        )
                ).MessageId
            );
        }
        async Task DrainAsync(ServiceProvider node)
        {
            MailOutboxTenantDispatcher dispatcher =
                node.GetRequiredService<MailOutboxTenantDispatcher>();
            while (await dispatcher.PassAsync(fixture.Database(1), default)) { }
        }

        await Task.WhenAll(
            Task.Run(() => DrainAsync(first)),
            Task.Run(() => DrainAsync(second))
        );
        Assert.All(ids, id => Assert.Equal(1, transport.Count(id)));
        Assert.Equal(24, transport.Sent.Count);
    }

    private static async Task StartingAsync(ServiceProvider provider)
    {
        foreach (
            IHostedLifecycleService service in provider
                .GetServices<IHostedService>()
                .OfType<IHostedLifecycleService>()
        )
        {
            await service.StartingAsync(default);
        }
    }

    private static async Task WaitAsync(Func<bool> done)
    {
        DateTime limit = DateTime.UtcNow + Wait;
        while (!done())
        {
            Assert.True(DateTime.UtcNow < limit, "Timed out.");
            await Task.Delay(20);
        }
    }

    private static byte[] Bytes(int length) =>
        [
            .. Enumerable
                .Range(0, length)
                .Select(index => (byte)('a' + index % 26)),
        ];

    private static MailAttachment Csv(string name, int size) =>
        MailAttachment.FromContent(name, "text/csv", [.. Bytes(size)]);

    private static MailAttachment Reference(
        string name,
        string id,
        byte[] bytes
    ) =>
        MailAttachment.FromReference(
            name,
            "text/csv",
            new(
                "report.csv",
                id,
                "1",
                bytes.Length,
                Convert.ToHexStringLower(SHA256.HashData(bytes))
            )
        );

    private sealed class IndexedSource : IMailAttachmentSource
    {
        public byte[] Bytes { get; set; } = [];

        public ConcurrentQueue<MailAttachmentRequest> Requests { get; } = new();

        public Task<Stream?> OpenAsync(
            MailAttachmentRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Enqueue(request);
            return Task.FromResult<Stream?>(new MemoryStream(Bytes));
        }
    }

    private sealed class CapturingClassifier : IMailFailureClassifier
    {
        public ConcurrentQueue<MailFailureContext> Contexts { get; } = new();

        public MailFailureVerdict Classify(MailFailureContext context)
        {
            Contexts.Enqueue(context);
            return new(MailRetryDecision.Retry, "Captured");
        }
    }

    private sealed class PausingClassifier : IMailFailureClassifier
    {
        public MailFailureVerdict Classify(MailFailureContext context) =>
            new(MailRetryDecision.Retry, "Throttled")
            {
                PauseSender = TimeSpan.FromHours(1),
            };
    }

    private sealed class CapturingRenderer
    {
        private readonly TaskCompletionSource _gate = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public ConcurrentQueue<short?> Entries { get; } = new();

        public ConcurrentQueue<short?> Ambient { get; } = new();

        public ConcurrentQueue<Task<short?>> Captured { get; } = new();

        public void Release() => _gate.TrySetResult();

        public void Record(MailOutboxEntry entry)
        {
            Entries.Enqueue(entry.DatabaseIndex);
            Ambient.Enqueue(MailDispatchContext.DatabaseIndex);
            Captured.Enqueue(
                Task.Run(async () =>
                {
                    await _gate.Task;
                    return MailDispatchContext.DatabaseIndex;
                })
            );
        }
    }

    private sealed class CapturingRendererAdapter(
        IMailOutboxRenderer inner,
        CapturingRenderer capture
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
            capture.Record(entry);
            return inner.RenderAsync(
                entry,
                model,
                locale,
                itemImages,
                cancellationToken
            );
        }
    }
}
