using System.Data.Common;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxTests
{
    [Fact]
    public Task SqliteSendsOnceWithAStableMessageIdAndLogsTheAttempt() =>
        SendsOnceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresSendsOnceWithAStableMessageIdAndLogsTheAttempt() =>
        SendsOnceAsync(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresRetryingExecutionStrategyWrapsEveryTransaction()
    {
        await using var fixture = new MailOutboxFixture(
            postgres: true,
            retryOnFailure: true
        );
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.Rejected),
        };
        await using ServiceProvider provider = fixture.Services(transport);
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    DeduplicationKey = "once",
                }
            );
        Assert.True(
            (
                await provider
                    .GetRequiredService<IMailOutbox>()
                    .EnqueueAndSaveAsync(
                        MailOutboxFixture.Item() with
                        {
                            DeduplicationKey = "once",
                        }
                    )
            ).Duplicate
        );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Failed,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
        Assert.Equal(
            MailDeliveryStatus.Failed,
            (await context.Set<MailDeliveryLogRecord>().SingleAsync()).Status
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentDispatchersSendEachItemExactlyOnce()
    {
        await using var fixture = new MailOutboxFixture(postgres: true);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = async (mail, _) =>
            {
                await Task.Yield();
                return new(mail.MessageId, DateTimeOffset.UnixEpoch);
            },
        };
        var providers = new List<ServiceProvider>();
        try
        {
            for (int node = 0; node < 4; node++)
            {
                providers.Add(
                    fixture.Services(transport, options =>
                        options.Parallelism = 3
                    )
                );
            }
            IMailOutbox outbox = providers[0].GetRequiredService<IMailOutbox>();
            var ids = new List<string>();
            for (int index = 0; index < 60; index++)
            {
                ids.Add(
                    (
                        await outbox.EnqueueAndSaveAsync(
                            MailOutboxFixture.Item(
                                "u" + index + "@example.test"
                            )
                        )
                    ).MessageId
                );
            }
            await Task.WhenAll(
                providers.Select(provider =>
                    Task.Run(async () =>
                    {
                        MailOutboxDispatcher<MailOutboxContext> dispatcher =
                            Dispatcher(provider);
                        for (int round = 0; round < 100; round++)
                        {
                            await dispatcher.DispatchOnceAsync();
                            await using MailOutboxContext context =
                                fixture.CreateDbContext();
                            if (
                                !await context
                                    .Set<MailOutboxRecord>()
                                    .AnyAsync(row =>
                                        row.State != MailOutboxState.Accepted
                                    )
                            )
                            {
                                return;
                            }
                        }
                    })
                )
            );
            Assert.Equal(60, transport.Sent.Count);
            Assert.All(ids, id => Assert.Equal(1, transport.Count(id)));
            await using MailOutboxContext check = fixture.CreateDbContext();
            Assert.Equal(
                60,
                await check
                    .Set<MailDeliveryLogRecord>()
                    .CountAsync(row =>
                        row.Status == MailDeliveryStatus.Accepted
                    )
            );
        }
        finally
        {
            foreach (ServiceProvider provider in providers)
            {
                await provider.DisposeAsync();
            }
        }
    }

    [Fact]
    public Task SqliteEnqueueCommitsOrRollsBackWithTheCallerTransaction() =>
        EnqueueCommitsOrRollsBackWithTheCallerTransactionAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEnqueueCommitsOrRollsBackWithTheCallerTransaction() =>
        EnqueueCommitsOrRollsBackWithTheCallerTransactionAsync(true);

    [Fact]
    public Task SqliteMarkersStandForSeveralMailsAndHonourTheirRetention() =>
        MarkersStandForSeveralMailsAndHonourTheirRetentionAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMarkersStandForSeveralMailsAndHonourTheirRetention() =>
        MarkersStandForSeveralMailsAndHonourTheirRetentionAsync(true);

    [Fact]
    public Task SqliteMarkersMappedWithoutExpiryOrItemAreNeverPurged() =>
        MarkersMappedWithoutExpiryOrItemAreNeverPurgedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMarkersMappedWithoutExpiryOrItemAreNeverPurged() =>
        MarkersMappedWithoutExpiryOrItemAreNeverPurgedAsync(true);

    [Fact]
    public Task SqliteHostShadowColumnsAreSetThroughTheTrackedRecord() =>
        HostShadowColumnsAreSetThroughTheTrackedRecordAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresHostShadowColumnsAreSetThroughTheTrackedRecord() =>
        HostShadowColumnsAreSetThroughTheTrackedRecordAsync(true);

    [Fact]
    public Task SqliteOneItemPerSupersedeKeySurvivesEqualCreationTicks() =>
        TieBreakAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOneItemPerSupersedeKeySurvivesEqualCreationTicks() =>
        TieBreakAsync(true);

    [Fact]
    public async Task EnqueueInsideATransactionSupersedesOlderPendingItems()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult older = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                SupersedeKey = "digest:ada",
            }
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        MailEnqueueResult newer = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                SupersedeKey = "digest:ada",
            }
        );
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                MailOutboxState.Superseded,
                (
                    await context
                        .Set<MailOutboxRecord>()
                        .FindAsync(older.ItemId)
                )!.State
            );
        }
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(newer.MessageId, Assert.Single(transport.Sent).MessageId);
    }

    [Fact]
    public Task SqliteANewerItemEnqueuedBeforeTheMarkSupersedesAFailedAttempt() =>
        ANewerItemEnqueuedBeforeTheMarkSupersedesAFailedAttemptAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresANewerItemEnqueuedBeforeTheMarkSupersedesAFailedAttempt() =>
        ANewerItemEnqueuedBeforeTheMarkSupersedesAFailedAttemptAsync(true);

    [Fact]
    public async Task UnknownOutcomesAreNeverResentByDefault()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.UnknownOutcome)
                {
                    Transport = MailTransportNames.Graph,
                },
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult queued = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item()
        );
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        await dispatcher.DispatchOnceAsync();
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        Assert.Single(transport.Sent);
        Assert.Equal(["unknown"], observer.Calls);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxRecord row = await context
                .Set<MailOutboxRecord>()
                .SingleAsync();
            Assert.Equal(MailOutboxState.UnknownOutcome, row.State);
            Assert.NotNull(row.Payload);
            MailDeliveryLogRecord log = await context
                .Set<MailDeliveryLogRecord>()
                .SingleAsync();
            Assert.Equal(MailDeliveryStatus.UnknownOutcome, log.Status);
            Assert.Equal(MailTransportNames.Graph, log.Transport);
        }
        transport.Behavior = null;
        Assert.Equal(
            MailRequeueResult.Requeued,
            await outbox.RequeueUnknownAsync(queued.ItemId)
        );
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(2, transport.Count(queued.MessageId));
        Assert.Equal(
            MailRequeueResult.WrongState,
            await outbox.RequeueUnknownAsync(queued.ItemId)
        );
        Assert.Equal(
            MailRequeueResult.NotFound,
            await outbox.RequeueUnknownAsync(Guid.NewGuid())
        );
    }

    [Fact]
    public async Task UnknownPayloadsAgeOutAndRequeueThenReportsThem()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.UnknownOutcome),
        };
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult first = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item()
        );
        MailEnqueueResult second = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        Assert.Equal(2, await dispatcher.DispatchOnceAsync());
        Assert.True(await outbox.AbandonUnknownAsync(second.ItemId));
        Assert.False(await outbox.AbandonUnknownAsync(second.ItemId));
        fixture.Clock.Advance(TimeSpan.FromDays(8));
        await dispatcher.MaintainAsync();
        Assert.Equal(
            MailRequeueResult.PayloadPurged,
            await outbox.RequeueUnknownAsync(first.ItemId)
        );
        fixture.Clock.Advance(TimeSpan.FromDays(30));
        await dispatcher.MaintainAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Empty(await context.Set<MailOutboxRecord>().ToArrayAsync());
        Assert.Equal(
            2,
            await context.Set<MailDeliveryLogRecord>().CountAsync()
        );
    }

    [Fact]
    public Task SqliteOptInResendKeepsTheMessageIdAndStopsAtMaxAttempts() =>
        OptInResendKeepsTheMessageIdAndStopsAtMaxAttemptsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOptInResendKeepsTheMessageIdAndStopsAtMaxAttempts() =>
        OptInResendKeepsTheMessageIdAndStopsAtMaxAttemptsAsync(true);

    [Fact]
    public async Task ALateCompletionRepairsAnItemTheSweeperRequeued()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var transport = new RecordingTransport
        {
            Behavior = async (mail, _) =>
            {
                entered.TrySetResult();
                await release.Task;
                return new(mail.MessageId, DateTimeOffset.UnixEpoch);
            },
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options => options.ResendUnknownOutcome = true)
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        Task<int> slow = dispatcher.DispatchOnceAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxRecord swept = await context
                .Set<MailOutboxRecord>()
                .SingleAsync();
            Assert.Equal(MailOutboxState.Pending, swept.State);
            Assert.Equal(1, swept.UnknownAttempts);
        }
        release.SetResult();
        await slow;
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        Assert.Equal(1, transport.Count(queued.MessageId));
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await check.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    [Fact]
    public async Task ExpiredSubmissionsBecomeUnknownAndExpiredLeasesAreRetried()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult submitting = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item()
        );
        MailEnqueueResult leased = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        long past = MailOutboxFixture.Start.UtcTicks - 1;
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            foreach (
                (Guid id, MailOutboxState state) in new[]
                {
                    (submitting.ItemId, MailOutboxState.Submitting),
                    (leased.ItemId, MailOutboxState.Leased),
                }
            )
            {
                var token = Guid.NewGuid();
                await context
                    .Set<MailOutboxRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(row => row.State, state)
                            .SetProperty(row => row.Attempts, 1)
                            .SetProperty(row => row.LeaseToken, token)
                            .SetProperty(row => row.LeaseExpiresUtcTicks, past)
                    );
            }
        }
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(leased.MessageId, Assert.Single(transport.Sent).MessageId);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord unknown = (
            await check.Set<MailOutboxRecord>().FindAsync(submitting.ItemId)
        )!;
        Assert.Equal(MailOutboxState.UnknownOutcome, unknown.State);
        Assert.Equal(
            2,
            (
                await check.Set<MailOutboxRecord>().FindAsync(leased.ItemId)
            )!.Attempts
        );
    }

    [Fact]
    public async Task TheHostedLoopSweepsAndReadsExpiredLeasesOnlyEveryThirtySeconds()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        async Task<Guid> ExpiredAsync(string recipient, MailOutboxState state)
        {
            MailEnqueueResult added = await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item(recipient)
            );
            await using MailOutboxContext context = fixture.CreateDbContext();
            Guid id = added.ItemId;
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.State, state)
                        .SetProperty(row => row.Attempts, 1)
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            fixture.Clock.GetUtcNow().UtcTicks - 1
                        )
                );
            return id;
        }
        async Task<MailOutboxState> StateAsync(Guid id)
        {
            await using MailOutboxContext check = fixture.CreateDbContext();
            return (await check.Set<MailOutboxRecord>().FindAsync(id))!.State;
        }
        Guid firstSubmitting = await ExpiredAsync(
            "a@example.test",
            MailOutboxState.Submitting
        );

        await dispatcher.HostedBatchAsync();

        Assert.Equal(
            MailOutboxState.UnknownOutcome,
            await StateAsync(firstSubmitting)
        );
        Guid secondSubmitting = await ExpiredAsync(
            "b@example.test",
            MailOutboxState.Submitting
        );
        Guid expiredLease = await ExpiredAsync(
            "c@example.test",
            MailOutboxState.Leased
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(0, (await dispatcher.HostedBatchAsync()).Claimed);

        Assert.Equal(
            MailOutboxState.Submitting,
            await StateAsync(secondSubmitting)
        );
        Assert.Equal(MailOutboxState.Leased, await StateAsync(expiredLease));
        fixture.Clock.Advance(TimeSpan.FromSeconds(21));

        Assert.Equal(1, (await dispatcher.HostedBatchAsync()).Claimed);

        Assert.Equal(
            MailOutboxState.UnknownOutcome,
            await StateAsync(secondSubmitting)
        );
        Assert.Single(transport.Sent);
        Guid third = await ExpiredAsync(
            "d@example.test",
            MailOutboxState.Submitting
        );

        // The direct call keeps its contract: it always sweeps.
        await dispatcher.DispatchOnceAsync();

        Assert.Equal(MailOutboxState.UnknownOutcome, await StateAsync(third));
    }

    [Fact]
    public async Task OutboxTransactionsSkipSavepointsExceptWhereAnObserverGetsTheContext()
    {
        var savepoints = new SavepointCounter();
        await using var fixture = new MailOutboxFixture(
            false,
            null,
            null,
            false,
            savepoints
        );
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        bool fail = false;
        var transport = new RecordingTransport
        {
            Behavior = (message, _) =>
                fail
                    ? throw new MailSubmissionException(
                        MailFailure.Unavailable,
                        statusCode: 503
                    )
                    : Task.FromResult(
                        new MailSubmission(
                            message.MessageId,
                            DateTimeOffset.UnixEpoch
                        )
                        {
                            Transport = "fake",
                            ProviderMessageId = "provider-1",
                        }
                    ),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options => options.MaxAttempts = 2),
            services => services.AddSingleton<IMailOutboxObserver>(observer)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        savepoints.Count = 0;

        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        Assert.Single(transport.Sent);
        Assert.Equal(0, savepoints.Count);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                MailOutboxState.Accepted,
                (await context.Set<MailOutboxRecord>().SingleAsync()).State
            );
        }
        fail = true;
        await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        savepoints.Count = 0;
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(["failed"], observer.Calls);
        Assert.True(savepoints.Count > 0);
    }

    [Fact]
    public async Task TheHostedLoopRecoversABacklogOfExpiredRowsInOneTick()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        // One tick only: the clock stands still and the next poll is far.
        await using ServiceProvider provider = fixture.Services(
            transport,
            options => options.PollInterval = TimeSpan.FromMinutes(5)
        );
        await ExpiredAsync(fixture, provider, 35, MailOutboxState.Leased);
        await ExpiredAsync(fixture, provider, 25, MailOutboxState.Submitting);
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );

        await dispatcher.StartAsync(default);
        try
        {
            for (int wait = 0; wait < 100; wait++)
            {
                if (
                    transport.Sent.Count == 35
                    && await ExpiredCountAsync(fixture) == 0
                )
                {
                    break;
                }
                await Task.Delay(100);
            }
        }
        finally
        {
            await dispatcher.StopAsync(default);
        }

        Assert.Equal(0, await ExpiredCountAsync(fixture));
        Assert.Equal(35, transport.Sent.Count);
    }

    [Fact]
    public async Task ExpiredLeasesGoBeforeAPendingBacklog()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await ExpiredAsync(fixture, provider, 12, MailOutboxState.Leased);
        for (int index = 0; index < 40; index++)
        {
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item("p" + index + "@example.test")
            );
        }
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );

        Assert.Equal(
            new MailOutboxPass(10, false, true),
            await dispatcher.HostedBatchAsync()
        );
        Assert.Equal(
            new MailOutboxPass(10, false, false),
            await dispatcher.HostedBatchAsync()
        );

        Assert.Equal(0, await ExpiredCountAsync(fixture));
        Assert.Equal(
            8,
            transport.Sent.Count(mail => mail.To[0].StartsWith('p'))
        );
    }

    [Fact]
    public async Task ExpiredRowsOfAPausedSenderNeverKeepTheLoopRunning()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(
                    MailFailure.Throttled,
                    retryAfter: TimeSpan.FromMinutes(10),
                    statusCode: 429
                ),
        };
        await using ServiceProvider provider = fixture.Services(transport);
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        await ExpiredAsync(fixture, provider, 5, MailOutboxState.Leased);

        Assert.Equal(default, await dispatcher.HostedBatchAsync());

        // A read full of them may hide others: due again, at the next poll.
        await ExpiredAsync(fixture, provider, 30, MailOutboxState.Leased);
        fixture.Clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(
            new MailOutboxPass(0, false, true),
            await dispatcher.HostedBatchAsync()
        );
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task AFailedSweepIsRetriedAtTheNextPollAndThenEveryThirtySeconds()
    {
        var sweeps = new SweepReads();
        await using var fixture = new MailOutboxFixture(interceptors: sweeps);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        await ExpiredAsync(fixture, provider, 1, MailOutboxState.Submitting);
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        async Task FailsAsync() =>
            await Assert.ThrowsAsync<TimeoutException>(() =>
                dispatcher.HostedBatchAsync()
            );
        var poll = TimeSpan.FromSeconds(5);
        sweeps.Failing = true;

        await FailsAsync();
        fixture.Clock.Advance(poll);
        await FailsAsync();
        fixture.Clock.Advance(poll);

        // Still failing: no sweep at this poll, and the pending mail goes.
        Assert.Equal(1, (await dispatcher.HostedBatchAsync()).Claimed);
        Assert.Equal(2, sweeps.Count);
        fixture.Clock.Advance(TimeSpan.FromSeconds(25));
        await FailsAsync();
        fixture.Clock.Advance(poll);
        await dispatcher.HostedBatchAsync();
        Assert.Equal(3, sweeps.Count);

        sweeps.Failing = false;
        fixture.Clock.Advance(TimeSpan.FromSeconds(25));
        await dispatcher.HostedBatchAsync();
        Assert.Equal(0, await ExpiredCountAsync(fixture));

        // A success starts over: the next failure is retried at once.
        sweeps.Failing = true;
        fixture.Clock.Advance(TimeSpan.FromSeconds(30));
        await FailsAsync();
        await FailsAsync();
    }

    [Fact]
    public async Task ADeadlockedClaimLosesThatItemOnly()
    {
        var deadlock = new DeadlockOnce(sql =>
            sql.Contains("LeaseToken", StringComparison.Ordinal)
        );
        await using var fixture = new MailOutboxFixture(interceptors: deadlock);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        for (int mail = 0; mail < 2; mail++)
        {
            await provider
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        }

        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.True(deadlock.Failed);
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
    }

    [Fact]
    public async Task ADeadlockedMarkOfASentMailIsWrittenAgain()
    {
        var deadlock = new DeadlockOnce(sql =>
            sql.Contains("\"CompletedUtcTicks\" = @", StringComparison.Ordinal)
        );
        await using var fixture = new MailOutboxFixture(interceptors: deadlock);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());

        Assert.True(deadlock.Failed);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    [Fact]
    public async Task AClockSetBackDoesNotHoldTheSweep()
    {
        var sweeps = new SweepReads();
        await using var fixture = new MailOutboxFixture(interceptors: sweeps);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        await dispatcher.HostedBatchAsync();
        fixture.Clock.Advance(TimeSpan.FromHours(-1));

        await dispatcher.HostedBatchAsync();
        await dispatcher.HostedBatchAsync();

        Assert.Equal(2, sweeps.Count);
    }

    [Fact]
    public async Task TheHostedLoopSweepsOnceWhileTheIntervalRuns()
    {
        var sweeps = new SweepReads();
        await using var fixture = new MailOutboxFixture(interceptors: sweeps);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            options => options.PollInterval = TimeSpan.FromMilliseconds(100)
        );
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );

        await dispatcher.StartAsync(default);
        try
        {
            // Each mail needs a later poll than the one before.
            for (int mail = 1; mail <= 3; mail++)
            {
                await provider
                    .GetRequiredService<IMailOutbox>()
                    .EnqueueAndSaveAsync(MailOutboxFixture.Item());
                for (
                    int wait = 0;
                    wait < 300 && transport.Sent.Count < mail;
                    wait++
                )
                {
                    await Task.Delay(50);
                }
                Assert.Equal(mail, transport.Sent.Count);
            }
        }
        finally
        {
            await dispatcher.StopAsync(default);
        }

        Assert.Equal(1, sweeps.Count);
    }

    [Fact]
    public Task SqliteTwoDispatchersRecoverAnExpiredBacklogOnce() =>
        TwoDispatchersRecoverAnExpiredBacklogOnceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoDispatchersRecoverAnExpiredBacklogOnce() =>
        TwoDispatchersRecoverAnExpiredBacklogOnceAsync(true);

    [Fact]
    public Task SqliteABatchWhoseCommitReportsAFailureIsRetriedOnce() =>
        LostBatchCommitAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresABatchWhoseCommitReportsAFailureIsRetriedOnce() =>
        LostBatchCommitAsync(true);

    [Fact]
    public Task SqliteAHostWriterGoesOnAfterAFailedSave() =>
        HostWriterRecoversAsync(false);

    // PostgreSQL aborts a transaction whose failed save has no savepoint.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAHostWriterGoesOnAfterAFailedSave() =>
        HostWriterRecoversAsync(true);

    [Fact]
    public async Task AHostWriterKeepsTheAutomaticSavepoints()
    {
        var savepoints = new SavepointCounter();
        await using var fixture = new MailOutboxFixture(
            interceptors: savepoints
        );
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddSingleton<IMailOutboxWriter>(
                    provider => new HostWriter(
                        ActivatorUtilities.CreateInstance<EfMailOutboxWriter>(
                            provider
                        )
                    )
                )
        );
        savepoints.Count = 0;

        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        Assert.True(savepoints.Count > 0);
    }

    [Fact]
    public async Task AnObserverContextKeepsTheSavepointsTheHostTurnedOff()
    {
        var savepoints = new SavepointCounter();
        await using var fixture = new MailOutboxFixture(
            interceptors: savepoints
        );
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver { Throws = 1 };
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport
            {
                Behavior = (_, _) =>
                    throw new MailSubmissionException(MailFailure.Rejected),
            },
            extra: services =>
                services
                    .AddSingleton<IMailOutboxObserver>(observer)
                    .AddSingleton<IDbContextFactory<MailOutboxContext>>(
                        new WithoutSavepoints(fixture)
                    )
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        savepoints.Count = 0;

        // The first call throws and the maintenance delivers it again.
        await dispatcher.DispatchOnceAsync();
        await dispatcher.MaintainAsync();

        Assert.Equal(["throw", "failed"], observer.Calls);
        Assert.Equal(0, savepoints.Count);
    }

    [Fact]
    public async Task RetriesBackOffUntilMaxAttemptsAndThenFail()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(
                    MailFailure.Unavailable,
                    statusCode: 503
                ),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options => options.MaxAttempts = 2),
            services => services.AddSingleton<IMailOutboxObserver>(observer)
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxRecord pending = await context
                .Set<MailOutboxRecord>()
                .SingleAsync();
            Assert.Equal(MailOutboxState.Pending, pending.State);
            Assert.Null(pending.LeaseToken);
            Assert.StartsWith(
                "Unavailable; failure=Unavailable; status=503",
                pending.LastError,
                StringComparison.Ordinal
            );
        }
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(["failed"], observer.Calls);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord failed = await check
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, failed.State);
        Assert.Null(failed.Payload);
        Assert.Equal(2, await check.Set<MailDeliveryLogRecord>().CountAsync());
    }

    [Theory]
    [InlineData(429, null, true)]
    [InlineData(421, null, true)]
    [InlineData(450, 30, true)]
    [InlineData(450, null, false)]
    public async Task ThrottlingPausesOnlyThatSender(
        int status,
        int? retryAfterSeconds,
        bool pauses
    )
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        TimeSpan? retryAfter = retryAfterSeconds is { } seconds
            ? TimeSpan.FromSeconds(seconds)
            : null;
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(
                    MailFailure.Throttled,
                    retryAfter,
                    status
                ),
        };
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        Assert.Equal(2, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(pauses ? 1 : 2, transport.Sent.Count);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            pauses ? [0, 1] : [1, 1],
            (await context.Set<MailOutboxRecord>().ToArrayAsync())
                .Select(row => row.Attempts)
                .Order()
        );
    }

    [Fact]
    public async Task TheClampKeepsACustomRetryAfterSubmissionUnknown()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        Exception[] errors =
        [
            new InvalidOperationException("socket closed"),
            new MailSubmissionException(MailFailure.UnknownOutcome),
        ];
        foreach (Exception error in errors)
        {
            var transport = new RecordingTransport
            {
                Behavior = (_, _) => throw error,
            };
            await using ServiceProvider provider = fixture.Services(
                transport,
                extra: services =>
                    services.AddSingleton<IMailFailureClassifier>(
                        new AlwaysRetry()
                    )
            );
            MailEnqueueResult queued = await provider
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(MailOutboxFixture.Item());
            await Dispatcher(provider).DispatchOnceAsync();
            await using MailOutboxContext context = fixture.CreateDbContext();
            Assert.Equal(
                MailOutboxState.UnknownOutcome,
                (
                    await context
                        .Set<MailOutboxRecord>()
                        .FindAsync(queued.ItemId)
                )!.State
            );
        }
        // A cancellation after submission started proves nothing: an HTTP
        // timeout can fire after the request left.
        var cancelled = new RecordingTransport
        {
            Behavior = (_, _) => throw new OperationCanceledException(),
        };
        await using ServiceProvider retried = fixture.Services(cancelled);
        MailEnqueueResult item = await retried
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await Dispatcher(retried).DispatchOnceAsync();
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.UnknownOutcome,
            (await check.Set<MailOutboxRecord>().FindAsync(item.ItemId))!.State
        );
    }

    [Fact]
    public async Task ACustomRetryWithResendKeepsTheUnknownBookkeeping()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.UnknownOutcome),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options =>
            {
                options.ResendUnknownOutcome = true;
                options.MaxAttempts = 2;
            }),
            services =>
            {
                services.AddSingleton<IMailFailureClassifier>(
                    new AlwaysRetry()
                );
                services.AddSingleton<IMailOutboxObserver>(observer);
            }
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await DrainAsync(fixture, Dispatcher(provider));
        Assert.Equal(2, transport.Sent.Count);
        Assert.Equal(["unknown"], observer.Calls);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.UnknownOutcome, row.State);
        Assert.Equal(2, row.UnknownAttempts);
        Assert.All(
            await context.Set<MailDeliveryLogRecord>().ToArrayAsync(),
            log => Assert.Equal(MailDeliveryStatus.UnknownOutcome, log.Status)
        );
    }

    [Fact]
    public async Task HostShutdownDuringASlowSubmitStillMarksTheItem()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var transport = new RecordingTransport
        {
            Behavior = async (mail, cancellationToken) =>
            {
                entered.TrySetResult();
                await release.Task;
                cancellationToken.ThrowIfCancellationRequested();
                return new(mail.MessageId, DateTimeOffset.UnixEpoch);
            },
        };
        await using ServiceProvider provider = fixture.Services(transport);
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        using var stopping = new CancellationTokenSource();
        Task<int> dispatch = Dispatcher(provider)
            .DispatchOnceAsync(stopping.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await stopping.CancelAsync();
        release.SetResult();
        Assert.Equal(1, await dispatch);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
        Assert.Equal(
            MailDeliveryStatus.Accepted,
            (await context.Set<MailDeliveryLogRecord>().SingleAsync()).Status
        );
    }

    [Fact]
    public async Task ThrottlingTheSystemSenderLetsConnectedSendersContinue()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(
                    MailFailure.Throttled,
                    null,
                    429
                ),
        };
        var connected = new RecordingConnectedTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IConnectedMailTransport>(connected)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        MailEnqueueResult other = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("carol@example.test") with
            {
                Sender = "conn-1",
            }
        );
        Assert.Equal(3, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Single(transport.Sent);
        Assert.Equal(other.MessageId, Assert.Single(connected.Sent).MessageId);
        Assert.Equal("conn-1", connected.Connection);
        Assert.Null(Assert.Single(connected.Databases));
    }

    [Fact]
    public async Task AHostStopDuringRenderingReleasesTheItem()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        using var stopping = new CancellationTokenSource();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddScoped<IMailOutboxRenderer>(
                    _ => new AbortingRenderer(stopping)
                )
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await Dispatcher(provider).DispatchOnceAsync(stopping.Token);
        Assert.Empty(transport.Sent);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Pending, row.State);
        Assert.Equal(0, row.Attempts);
        Assert.Null(row.LastError);
        Assert.Null(row.LeaseToken);
    }

    [Fact]
    public async Task ASupersedeBetweenClaimAndSubmitStopsTheSend()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        var transport = new RecordingTransport();
        var resolver = new SupersedingResolver(fixture);
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
            {
                services.AddSingleton<IMailOutboxLocaleResolver>(resolver);
                services.AddSingleton<IMailOutboxObserver>(observer);
            }
        );
        resolver.Writer = provider.GetRequiredService<IMailOutboxWriter>();
        MailEnqueueResult first = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    SupersedeKey = "digest:ada",
                }
            );
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Empty(transport.Sent);
        Assert.Empty(observer.Calls);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                MailOutboxState.Superseded,
                (
                    await context
                        .Set<MailOutboxRecord>()
                        .FindAsync(first.ItemId)
                )!.State
            );
        }
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task ARoutingColumnChangedInTheTableMakesThePayloadUnreadable()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == queued.ItemId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.Recipient,
                        "attacker@example.test"
                    )
                );
        }
        await Dispatcher(provider).DispatchOnceAsync();
        Assert.Empty(transport.Sent);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord failed = await check
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, failed.State);
        Assert.Equal("PayloadUnreadable", failed.LastError);
    }

    [Fact]
    public async Task AnObserverThatKeepsFailingIsGivenUp()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver { Throws = 100 };
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.Rejected),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            options => options.MaxObserverAttempts = 3,
            services => services.AddSingleton<IMailOutboxObserver>(observer)
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        await dispatcher.DispatchOnceAsync();
        for (int round = 0; round < 5; round++)
        {
            await dispatcher.MaintainAsync();
        }
        Assert.Equal(3, observer.Calls.Count);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.False(row.NotifyPending);
        Assert.Equal(3, row.NotifyAttempts);
    }

    [Fact]
    public async Task MarkerKeysComeBackAsTheCallerSpelledThem()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(new());
        IMailOutboxWriter writer =
            provider.GetRequiredService<IMailOutboxWriter>();
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.True(await writer.AddMarkerAsync("Licence:7", context));
        Assert.False(await writer.AddMarkerAsync("licence:7", context));
        IReadOnlySet<string> existing = await writer.ExistingMarkersAsync(
            ["licence:7", "licence:8"],
            context
        );
        Assert.Equal("licence:7", Assert.Single(existing));
    }

    [Fact]
    public async Task AnUnknownResendWaitsForTheRetryAfter()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(
                    MailFailure.UnknownOutcome,
                    TimeSpan.FromMinutes(40)
                ),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options => options.ResendUnknownOutcome = true)
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await Dispatcher(provider).DispatchOnceAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Pending, row.State);
        Assert.True(
            row.DueUtcTicks >= MailOutboxFixture.Start.AddMinutes(40).UtcTicks
        );
    }

    [Fact]
    public async Task AnInvalidCustomVerdictFallsBackToTheDefaultClassifier()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.Rejected),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailFailureClassifier>(
                    new InvalidVerdict()
                )
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await Dispatcher(provider).DispatchOnceAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.StartsWith("Rejected", row.LastError, StringComparison.Ordinal);
    }

    [Fact]
    public void WithTransportKeepsTheOriginalStackTrace()
    {
        MailSubmissionException thrown;
        try
        {
            ThrowRejected();
            throw new InvalidOperationException("Unreachable.");
        }
        catch (MailSubmissionException error)
        {
            thrown = error;
        }
        MailSubmissionException named = thrown.WithTransport(
            MailTransportNames.Smtp
        );
        Assert.NotSame(thrown, named);
        Assert.Equal(MailTransportNames.Smtp, named.Transport);
        Assert.Equal(MailFailure.Rejected, named.Failure);
        Assert.Contains(
            nameof(ThrowRejected),
            named.StackTrace,
            StringComparison.Ordinal
        );
        Assert.Same(named, named.WithTransport(MailTransportNames.Graph));
        Assert.Throws<ArgumentException>(() =>
            thrown.WithTransport("Not Valid")
        );
    }

    [Fact]
    public void TheClampListsEveryKnownNotSentFailure()
    {
        var retry = new MailFailureVerdict(MailRetryDecision.Retry, "x");
        foreach (MailFailure failure in Enum.GetValues<MailFailure>())
        {
            Assert.Equal(
                failure == MailFailure.UnknownOutcome
                    ? MailRetryDecision.Unknown
                    : MailRetryDecision.Retry,
                MailOutboxDispatcher<MailOutboxContext>
                    .Clamp(retry, new MailSubmissionException(failure), true)
                    .Decision
            );
        }
        Assert.Equal(
            MailRetryDecision.Unknown,
            MailOutboxDispatcher<MailOutboxContext>
                .Clamp(retry, new OperationCanceledException(), true)
                .Decision
        );
        var fail = new MailFailureVerdict(MailRetryDecision.Fail, "x");
        Assert.Equal(
            MailRetryDecision.Unknown,
            MailOutboxDispatcher<MailOutboxContext>
                .Clamp(fail, new IOException(), true)
                .Decision
        );
        Assert.Equal(
            MailRetryDecision.Unknown,
            MailOutboxDispatcher<MailOutboxContext>
                .Clamp(
                    fail with
                    {
                        Decision = (MailRetryDecision)42,
                    },
                    new IOException(),
                    true
                )
                .Decision
        );
        Assert.Equal(
            MailRetryDecision.Fail,
            MailOutboxDispatcher<MailOutboxContext>
                .Clamp(
                    fail,
                    new MailSubmissionException(MailFailure.Rejected),
                    true
                )
                .Decision
        );
        Assert.False(
            MailOutboxDispatcher<MailOutboxContext>.ValidVerdict(
                fail with
                {
                    Decision = (MailRetryDecision)42,
                }
            )
        );
        Assert.False(
            MailOutboxDispatcher<MailOutboxContext>.ValidVerdict(
                fail with
                {
                    Reason = null!,
                }
            )
        );
        Assert.False(
            MailOutboxDispatcher<MailOutboxContext>.ValidVerdict(
                fail with
                {
                    RetryAfter = TimeSpan.FromSeconds(-1),
                }
            )
        );
        Assert.Equal(
            MailRetryDecision.Unknown,
            MailOutboxDispatcher<MailOutboxContext>
                .Clamp(retry, new IOException(), true)
                .Decision
        );
        Assert.Equal(
            MailRetryDecision.Retry,
            MailOutboxDispatcher<MailOutboxContext>
                .Clamp(retry, new IOException(), false)
                .Decision
        );
    }

    [Fact]
    public void TheDefaultClassifierRetriesTransientRenderErrorsAndPausesOnThrottling()
    {
        var classifier = new DefaultMailFailureClassifier(
            new() { BackOffBase = TimeSpan.FromSeconds(30) }
        );
        MailFailureVerdict Classify(
            Exception error,
            MailFailureStage stage = MailFailureStage.Render
        ) =>
            classifier.Classify(
                new(Entry(), 1, stage, error, stage == MailFailureStage.Submit)
            );
        Assert.Equal(
            MailRetryDecision.Retry,
            Classify(
                new InvalidOperationException("x", new TestDbException())
            ).Decision
        );
        Assert.Equal(
            MailRetryDecision.Retry,
            Classify(new MailTemplateNotFoundException()).Decision
        );
        Assert.Equal(
            "RenderFailed",
            Classify(new TemplateLimitException(TemplateLimit.Output)).Reason
        );
        Assert.Equal(
            "PayloadUnreadable",
            Classify(
                new System.Security.Cryptography.CryptographicException()
            ).Reason
        );
        Assert.Equal(
            MailRetryDecision.Unknown,
            Classify(
                new InvalidOperationException(),
                MailFailureStage.Submit
            ).Decision
        );
        Assert.Equal(
            MailRetryDecision.Fail,
            Classify(
                new MailSubmissionException(MailFailure.MessageTooLarge),
                MailFailureStage.Submit
            ).Decision
        );
        Assert.Equal(
            TimeSpan.FromSeconds(30),
            Classify(
                new MailSubmissionException(MailFailure.Throttled, null, 429),
                MailFailureStage.Submit
            ).PauseSender
        );
        Assert.Equal(
            TimeSpan.FromHours(1),
            Classify(
                new MailSubmissionException(
                    MailFailure.Throttled,
                    TimeSpan.FromHours(5),
                    503
                ),
                MailFailureStage.Submit
            ).PauseSender
        );
        Assert.Null(
            Classify(
                new MailSubmissionException(MailFailure.Throttled, null, 451),
                MailFailureStage.Submit
            ).PauseSender
        );
    }

    [Fact]
    public async Task MissingTemplatesAndTransientRenderErrorsAreRetriedBounded()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options => options.MaxAttempts = 2)
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item(key: "missing"));
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        await dispatcher.DispatchOnceAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxRecord row = await context
                .Set<MailOutboxRecord>()
                .SingleAsync();
            Assert.Equal(MailOutboxState.Pending, row.State);
            Assert.Equal("TemplateNotFound", row.LastError);
            Assert.Empty(
                await context.Set<MailDeliveryLogRecord>().ToArrayAsync()
            );
        }
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await dispatcher.DispatchOnceAsync();
        Assert.Empty(transport.Sent);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                MailOutboxState.Failed,
                (await context.Set<MailOutboxRecord>().SingleAsync()).State
            );
        }
        var flaky = new FlakyRenderer();
        await using ServiceProvider transient = fixture.Services(
            transport,
            extra: services =>
                services.AddScoped<IMailOutboxRenderer>(_ => flaky)
        );
        await transient
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item("bob@example.test"));
        await Dispatcher(transient).DispatchOnceAsync();
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(
            "Transient",
            (
                await check
                    .Set<MailOutboxRecord>()
                    .SingleAsync(row => row.Recipient == "bob@example.test")
            ).LastError
        );
    }

    [Fact]
    public async Task APayloadCopiedToAnotherItemIsUnreadable()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult source = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item()
        );
        MailEnqueueResult target = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        Assert.Equal(
            new MailKeyRingProbe(2, 0),
            await outbox.ProbeKeyRingAsync(10)
        );
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            byte[] payload = (
                await context.Set<MailOutboxRecord>().FindAsync(source.ItemId)
            )!.Payload!;
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == target.ItemId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Payload, payload)
                );
        }
        Assert.Equal(
            new MailKeyRingProbe(2, 1),
            await outbox.ProbeKeyRingAsync(10)
        );
        await using (
            ServiceProvider rotated = fixture.Services(
                transport,
                protector: new DataProtectionSecretProtector(
                    new EphemeralDataProtectionProvider()
                )
            )
        )
        {
            Assert.Equal(
                new MailKeyRingProbe(2, 2),
                await rotated
                    .GetRequiredService<IMailOutbox>()
                    .ProbeKeyRingAsync(10)
            );
        }
        Assert.Equal(2, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(source.MessageId, Assert.Single(transport.Sent).MessageId);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord failed = (
            await check.Set<MailOutboxRecord>().FindAsync(target.ItemId)
        )!;
        Assert.Equal(MailOutboxState.Failed, failed.State);
        Assert.Equal("PayloadUnreadable", failed.LastError);
    }

    // An observer fails by throwing, or by a change that cannot be saved.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AThrowingObserverRollsBackAndIsCalledAgainLater(
        bool onSave
    )
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver { Throws = 1, OnSave = onSave };
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.Rejected),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        await dispatcher.DispatchOnceAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxRecord row = await context
                .Set<MailOutboxRecord>()
                .SingleAsync();
            Assert.Equal(MailOutboxState.Failed, row.State);
            Assert.True(row.NotifyPending);
            Assert.Empty(await context.Set<OutboxNote>().ToArrayAsync());
            Assert.Single(
                await context.Set<MailDeliveryLogRecord>().ToArrayAsync()
            );
        }
        await dispatcher.MaintainAsync();
        await dispatcher.MaintainAsync();
        Assert.Equal(["throw", "failed"], observer.Calls);
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.False(
            (await check.Set<MailOutboxRecord>().SingleAsync()).NotifyPending
        );
        Assert.Single(await check.Set<OutboxNote>().ToArrayAsync());
    }

    // A deferred constraint refuses the change of the observer at the commit.
    [Fact]
    public async Task AChangeRefusedAtTheCommitLeavesTheOutcome()
    {
        await using var fixture = new MailOutboxFixture(
            interceptors: new RefusedNotes()
        );
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.Rejected),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        await Dispatcher(provider).DispatchOnceAsync();

        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.True(row.NotifyPending);
        Assert.Empty(await context.Set<OutboxNote>().ToArrayAsync());
    }

    [Fact]
    public async Task QueriesPageTheOutboxAndTheDeliveryLog()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        for (int index = 0; index < 3; index++)
        {
            await outbox.EnqueueAndSaveAsync(
                MailOutboxFixture.Item("u" + index + "@example.test") with
                {
                    CorrelationKey = index == 0 ? "first" : null,
                    Context = "{\"team\":7}",
                }
            );
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        }
        var page = (OffsetPaginationRequest)
            PaginationParser.Parse(new(Page: 1, PageSize: 2)).Value;
        OffsetPage<MailOutboxEntry> entries = await outbox.QueryAsync(
            new(),
            page
        );
        Assert.Equal(2, entries.Items.Count);
        Assert.True(entries.HasMore);
        Assert.Equal("u2@example.test", entries.Items[0].Recipient);
        Assert.Equal("{\"team\":7}", entries.Items[0].Context);
        Assert.Equal(
            "u0@example.test",
            Assert
                .Single(
                    (
                        await outbox.QueryAsync(
                            new() { CorrelationKey = "first" },
                            page
                        )
                    ).Items
                )
                .Recipient
        );
        await Dispatcher(provider).DispatchOnceAsync();
        IMailDeliveryLog log = provider.GetRequiredService<IMailDeliveryLog>();
        OffsetPage<MailDeliveryEntry> logged = await log.QueryAsync(
            new()
            {
                Status = MailDeliveryStatus.Accepted,
                From = MailOutboxFixture.Start,
            },
            page
        );
        Assert.Equal(2, logged.Items.Count);
        Assert.True(logged.HasMore);
        Assert.Equal("fake", logged.Items[0].Record.Transport);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            log.QueryAsync(
                new(),
                (OffsetPaginationRequest)
                    PaginationParser
                        .Parse(
                            new(Page: 1, PageSize: 101),
                            new(maximumSize: 500)
                        )
                        .Value
            )
        );
        await log.RecordAsync(
            new(
                "x@example.test",
                "welcome",
                "en",
                new string('s', 300),
                MailDeliveryStatus.Failed,
                MailOutboxFixture.Start.AddDays(-40)
            )
            {
                Error = new string('e', 2000),
            }
        );
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailDeliveryLogRecord manual = await context
                .Set<MailDeliveryLogRecord>()
                .SingleAsync(row => row.Recipient == "x@example.test");
            Assert.Equal(200, manual.Subject.Length);
            Assert.Equal(1000, manual.Error!.Length);
        }
        Assert.Equal(
            1,
            await log.PurgeAsync(MailOutboxFixture.Start.AddDays(-1))
        );
    }

    private static async Task EnqueueCommitsOrRollsBackWithTheCallerTransactionAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(new());
        IMailOutboxWriter writer =
            provider.GetRequiredService<IMailOutboxWriter>();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            await writer.EnqueueAsync(
                MailOutboxFixture.Item() with
                {
                    DeduplicationKey = "rolled-back",
                },
                context
            );
            await context.SaveChangesAsync();
            await transaction.RollbackAsync();
        }
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Empty(await context.Set<MailOutboxRecord>().ToArrayAsync());
            Assert.Empty(
                await context.Set<MailOutboxMarkerRecord>().ToArrayAsync()
            );
            MailOutboxEnqueueResult added = await writer.EnqueueAsync(
                MailOutboxFixture.Item() with
                {
                    DeduplicationKey = "rolled-back",
                },
                context
            );
            MailOutboxEnqueueResult again = await writer.EnqueueAsync(
                MailOutboxFixture.Item() with
                {
                    DeduplicationKey = "rolled-back",
                },
                context
            );
            Assert.False(added.Duplicate);
            Assert.NotNull(added.Record);
            Assert.True(again.Duplicate);
            Assert.Null(again.Record);
            await context.SaveChangesAsync();
        }
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxRecord row = await context
                .Set<MailOutboxRecord>()
                .SingleAsync();
            MailOutboxMarkerRecord marker = await context
                .Set<MailOutboxMarkerRecord>()
                .SingleAsync();
            Assert.Equal(row.Id, marker.ItemId);
            Assert.Null(marker.ExpiresUtcTicks);
            Assert.DoesNotContain(
                "Ada",
                System.Text.Encoding.UTF8.GetString(row.Payload!),
                StringComparison.Ordinal
            );
        }
        // A concurrent enqueue that wins the marker surfaces at SaveChanges.
        await using MailOutboxContext first = fixture.CreateDbContext();
        await using MailOutboxContext second = fixture.CreateDbContext();
        await writer.EnqueueAsync(
            MailOutboxFixture.Item() with
            {
                DeduplicationKey = "race",
            },
            first
        );
        await writer.EnqueueAsync(
            MailOutboxFixture.Item() with
            {
                DeduplicationKey = "race",
            },
            second
        );
        await first.SaveChangesAsync();
        await Assert.ThrowsAsync<DbUpdateException>(() =>
            second.SaveChangesAsync()
        );
    }

    private static async Task MarkersStandForSeveralMailsAndHonourTheirRetentionAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new(),
            options => options.MarkerRetention = TimeSpan.FromDays(1)
        );
        IMailOutboxWriter writer =
            provider.GetRequiredService<IMailOutboxWriter>();
        string[] keys =
        [
            .. Enumerable
                .Range(0, 70)
                .Select(index => "licence:42:threshold:" + index),
        ];
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            foreach (string key in keys[..65])
            {
                Assert.True(await writer.AddMarkerAsync(key, context));
            }
            await context.SaveChangesAsync();
            Assert.True(await writer.AddMarkerAsync(keys[66], context));
            Assert.False(await writer.AddMarkerAsync(keys[66], context));
            Assert.False(await writer.AddMarkerAsync(keys[0], context));
            IReadOnlySet<string> existing = await writer.ExistingMarkersAsync(
                keys,
                context
            );
            Assert.Equal(66, existing.Count);
            Assert.Contains(keys[64], existing);
            Assert.Contains(keys[66], existing);
            Assert.DoesNotContain(keys[65], existing);
            await context.SaveChangesAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromDays(2));
        await Dispatcher(provider).MaintainAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Empty(
                await context.Set<MailOutboxMarkerRecord>().ToArrayAsync()
            );
        }
    }

    private static async Task MarkersMappedWithoutExpiryOrItemAreNeverPurgedAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(
            postgres,
            markers: builder =>
            {
                builder.Ignore(row => row.ItemId);
                builder.Ignore(row => row.ExpiresUtcTicks);
            }
        );
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new(),
            options => options.MarkerRetention = TimeSpan.FromDays(1)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult first = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                DeduplicationKey = "licence:7:expired",
            }
        );
        MailEnqueueResult duplicate = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                DeduplicationKey = "licence:7:expired",
            }
        );
        Assert.False(first.Duplicate);
        Assert.True(duplicate.Duplicate);
        Assert.Equal(Guid.Empty, duplicate.ItemId);
        fixture.Clock.Advance(TimeSpan.FromDays(400));
        await Dispatcher(provider).MaintainAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Single(
            await context.Set<MailOutboxMarkerRecord>().ToArrayAsync()
        );
    }

    private static async Task HostShadowColumnsAreSetThroughTheTrackedRecordAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(
            postgres,
            outbox: builder =>
            {
                builder.Property<string?>("SendingTeamId").HasMaxLength(64);
                builder.HasIndex("SendingTeamId");
            }
        );
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(new());
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            MailOutboxEnqueueResult result = await provider
                .GetRequiredService<IMailOutboxWriter>()
                .EnqueueAsync(MailOutboxFixture.Item(), context);
            context
                .Entry(result.Record!)
                .Property("SendingTeamId")
                .CurrentValue = "team-9";
            await context.SaveChangesAsync();
        }
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                "team-9",
                await context
                    .Set<MailOutboxRecord>()
                    .Select(row => EF.Property<string>(row, "SendingTeamId"))
                    .SingleAsync()
            );
        }
    }

    private static async Task ANewerItemEnqueuedBeforeTheMarkSupersedesAFailedAttemptAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var observer = new RecordingObserver();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult first = await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item() with
            {
                SupersedeKey = "reminder:ada",
            }
        );
        transport.Behavior = async (_, cancellationToken) =>
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            await using MailOutboxContext context = fixture.CreateDbContext();
            await provider
                .GetRequiredService<IMailOutboxWriter>()
                .EnqueueAsync(
                    MailOutboxFixture.Item() with
                    {
                        SupersedeKey = "reminder:ada",
                    },
                    context,
                    cancellationToken
                );
            await context.SaveChangesAsync(cancellationToken);
            throw new MailSubmissionException(
                MailFailure.Rejected,
                statusCode: 550
            );
        };
        Assert.Equal(1, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Empty(observer.Calls);
        await using MailOutboxContext check = fixture.CreateDbContext();
        MailOutboxRecord row = (
            await check.Set<MailOutboxRecord>().FindAsync(first.ItemId)
        )!;
        Assert.Equal(MailOutboxState.Superseded, row.State);
        Assert.Null(row.Payload);
        Assert.Equal(
            MailDeliveryStatus.Failed,
            (await check.Set<MailDeliveryLogRecord>().SingleAsync()).Status
        );
    }

    private static async Task OptInResendKeepsTheMessageIdAndStopsAtMaxAttemptsAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.UnknownOutcome),
        };
        await using ServiceProvider provider = fixture.Services(
            transport,
            Fast(options =>
            {
                options.ResendUnknownOutcome = true;
                options.MaxAttempts = 3;
            })
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await DrainAsync(fixture, Dispatcher(provider));
        Assert.Equal(3, transport.Count(queued.MessageId));
        Assert.All(transport.Sent, mail =>
            Assert.Equal("Welcome Ada", mail.Subject)
        );
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.UnknownOutcome, row.State);
        Assert.Equal(3, row.UnknownAttempts);
        Assert.All(
            await context.Set<MailDeliveryLogRecord>().ToArrayAsync(),
            log => Assert.Equal(MailDeliveryStatus.UnknownOutcome, log.Status)
        );
    }

    private static async Task SendsOnceAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    CorrelationKey = "signup:1",
                    Cc = ["copy@example.test"],
                }
            );
        MailOutboxDispatcher<MailOutboxContext> dispatcher = Dispatcher(
            provider
        );
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        OutgoingMail sent = Assert.Single(transport.Sent);
        Assert.Equal(
            queued.ItemId.ToString("N") + "@mail.test",
            sent.MessageId
        );
        Assert.Equal(queued.MessageId, sent.MessageId);
        Assert.Equal("Welcome Ada", sent.Subject);
        Assert.Equal("Hello Ada", sent.TextBody);
        Assert.Equal("noreply@app.test", sent.From);
        Assert.Equal("copy@example.test", Assert.Single(sent.Cc));
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(MailOutboxState.Accepted, row.State);
        Assert.Null(row.Payload);
        Assert.Null(row.RenderedPayload);
        Assert.Equal("en", row.ResolvedLocale);
        MailDeliveryLogRecord log = await context
            .Set<MailDeliveryLogRecord>()
            .SingleAsync();
        Assert.Equal(MailDeliveryStatus.Accepted, log.Status);
        Assert.Equal("Welcome Ada", log.Subject);
        Assert.Equal("fake", log.Transport);
        Assert.Equal("provider-1", log.ProviderMessageId);
        Assert.Equal(row.Id, log.OutboxItemId);
        Assert.Equal(1, log.Attempt);
        Assert.Equal("signup:1", log.CorrelationKey);
        Assert.Equal(row.TemplateRevision, log.TemplateRevision);
    }

    private static async Task TieBreakAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(transport);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            IMailOutboxWriter writer =
                provider.GetRequiredService<IMailOutboxWriter>();
            for (int index = 0; index < 4; index++)
            {
                await writer.EnqueueAsync(
                    MailOutboxFixture.Item() with
                    {
                        SupersedeKey = "digest:ada",
                    },
                    context
                );
            }
            await context.SaveChangesAsync();
        }
        Guid survivor;
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Assert.Single(
                await context
                    .Set<MailOutboxRecord>()
                    .Select(row => row.CreatedUtcTicks)
                    .Distinct()
                    .ToArrayAsync()
            );
            survivor = await context
                .Set<MailOutboxRecord>()
                .OrderByDescending(row => row.Id)
                .Select(row => row.Id)
                .FirstAsync();
        }
        Assert.Equal(4, await Dispatcher(provider).DispatchOnceAsync());
        Assert.Equal(
            survivor.ToString("N") + "@mail.test",
            Assert.Single(transport.Sent).MessageId
        );
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(
            3,
            await check
                .Set<MailOutboxRecord>()
                .CountAsync(row => row.State == MailOutboxState.Superseded)
        );
    }

    private static void ThrowRejected() =>
        throw new MailSubmissionException(MailFailure.Rejected);

    private static async Task DrainAsync(
        MailOutboxFixture fixture,
        MailOutboxDispatcher<MailOutboxContext> dispatcher
    )
    {
        for (int round = 0; round < 20; round++)
        {
            await dispatcher.DispatchOnceAsync();
            fixture.Clock.Advance(TimeSpan.FromHours(1));
        }
    }

    // The strategy runs the batch again: the markers of the commit that landed
    // answer it.
    private static async Task LostBatchCommitAsync(bool postgres)
    {
        var commit = new FailingCommit();
        await using var fixture = new MailOutboxFixture(
            postgres,
            retryOnFailure: true,
            interceptors: commit
        );
        await fixture.InitializeAsync();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        var outbox = (IBatchMailOutbox)
            provider.GetRequiredService<IMailOutbox>();
        // The server providers' strategies take a timeout as transient.
        commit.Arm(
            postgres ? () => new TimeoutException() : null,
            afterCommit: true
        );

        IReadOnlyList<MailEnqueueResult?> results =
            await outbox.EnqueueManyAndSaveAsync(
                [
                    .. Enumerable
                        .Range(0, 3)
                        .Select(index =>
                            MailOutboxFixture.Item() with
                            {
                                DeduplicationKey = "k-" + index,
                            }
                        ),
                ],
                default
            );

        Assert.False(commit.Armed);
        Assert.All(results, result => Assert.True(result!.Duplicate));
        await using MailOutboxContext context = fixture.CreateDbContext();
        Guid[] rows = await context
            .Set<MailOutboxRecord>()
            .Select(row => row.Id)
            .ToArrayAsync();
        Assert.Equal(rows.Order(), results.Select(row => row!.ItemId).Order());
        Assert.Equal(3, rows.Length);
    }

    private static async Task HostWriterRecoversAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        var taken = Guid.NewGuid();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            context.Add(new OutboxNote { Id = taken });
            await context.SaveChangesAsync();
        }
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddSingleton<IMailOutboxWriter>(
                    provider => new HostWriter(
                        ActivatorUtilities.CreateInstance<EfMailOutboxWriter>(
                            provider
                        ),
                        taken
                    )
                )
        );

        MailEnqueueResult added = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());

        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(
            added.ItemId,
            (await check.Set<MailOutboxRecord>().SingleAsync()).Id
        );
        Assert.Equal(1, await check.Set<OutboxNote>().CountAsync());
    }

    private static async Task TwoDispatchersRecoverAnExpiredBacklogOnceAsync(
        bool postgres
    )
    {
        await using var fixture = new MailOutboxFixture(postgres);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider first = fixture.Services(transport);
        await using ServiceProvider second = fixture.Services(transport);
        await ExpiredAsync(fixture, first, 35, MailOutboxState.Leased);

        for (
            int round = 0;
            round < 20 && await ExpiredCountAsync(fixture) > 0;
            round++
        )
        {
            await Task.WhenAll(
                new[] { first, second }.Select(provider =>
                    Task.Run(() => Dispatcher(provider).HostedBatchAsync())
                )
            );
        }

        Assert.Equal(0, await ExpiredCountAsync(fixture));
        Assert.Equal(35, transport.Sent.Count);
        Assert.Equal(
            35,
            transport.Sent.Select(mail => mail.MessageId).Distinct().Count()
        );
    }

    // Items a stopped node left behind with a lease that ran out.
    private static async Task ExpiredAsync(
        MailOutboxFixture fixture,
        ServiceProvider provider,
        int count,
        MailOutboxState state
    )
    {
        var ids = new List<Guid>();
        for (int index = 0; index < count; index++)
        {
            ids.Add(
                (
                    await provider
                        .GetRequiredService<IMailOutbox>()
                        .EnqueueAndSaveAsync(
                            MailOutboxFixture.Item(
                                "e" + index + "@example.test"
                            )
                        )
                ).ItemId
            );
        }
        await using MailOutboxContext context = fixture.CreateDbContext();
        long expired = fixture.Clock.GetUtcNow().UtcTicks - 1;
        foreach (Guid id in ids)
        {
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.State, state)
                        .SetProperty(row => row.Attempts, 1)
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(row => row.LeaseExpiresUtcTicks, expired)
                );
        }
    }

    private static async Task<int> ExpiredCountAsync(MailOutboxFixture fixture)
    {
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using MailOutboxContext context = fixture.CreateDbContext();
        return await context
            .Set<MailOutboxRecord>()
            .CountAsync(row =>
                (
                    row.State == MailOutboxState.Leased
                    || row.State == MailOutboxState.Submitting
                )
                && row.LeaseExpiresUtcTicks <= now
            );
    }

    private static Action<MailOutboxOptions> Fast(
        Action<MailOutboxOptions> configure
    ) =>
        options =>
        {
            options.BackOffBase = TimeSpan.FromSeconds(1);
            options.BackOffMax = TimeSpan.FromSeconds(10);
            configure(options);
        };

    private static MailOutboxDispatcher<MailOutboxContext> Dispatcher(
        ServiceProvider provider
    ) => provider.GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>();

    private static MailOutboxEntry Entry() =>
        new(
            Guid.NewGuid(),
            "qa",
            "welcome",
            "ada@example.test",
            null,
            null,
            "x@mail.test",
            MailOutboxState.Leased,
            1,
            null,
            null,
            MailOutboxFixture.Start
        );

    private sealed class InvalidVerdict : IMailFailureClassifier
    {
        public MailFailureVerdict Classify(MailFailureContext context) =>
            new((MailRetryDecision)42, "x");
    }

    private sealed class AbortingRenderer(CancellationTokenSource stopping)
        : IMailOutboxRenderer
    {
        public async Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            System.Collections.Immutable.ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        )
        {
            await stopping.CancelAsync();
            // Scriban reports cancellation with its own abort exception.
            throw new InvalidOperationException("Script aborted.");
        }
    }

    private sealed class SupersedingResolver(MailOutboxFixture fixture)
        : IMailOutboxLocaleResolver
    {
        public IMailOutboxWriter? Writer { get; set; }

        public async ValueTask<string?> ResolveAsync(
            MailOutboxEntry item,
            CancellationToken cancellationToken
        )
        {
            if (item.Recipient != "ada@example.test")
            {
                return null;
            }
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            await using MailOutboxContext context = fixture.CreateDbContext();
            await Writer!.EnqueueAsync(
                MailOutboxFixture.Item("bob@example.test") with
                {
                    SupersedeKey = "digest:ada",
                },
                context,
                cancellationToken
            );
            await context.SaveChangesAsync(cancellationToken);
            return null;
        }
    }

    private sealed class AlwaysRetry : IMailFailureClassifier
    {
        public MailFailureVerdict Classify(MailFailureContext context) =>
            new(MailRetryDecision.Retry, "CustomRetry");
    }

    private sealed class FlakyRenderer : IMailOutboxRenderer
    {
        public Task<MailOutboxRendering> RenderAsync(
            MailOutboxEntry entry,
            JsonElement model,
            string? locale,
            System.Collections.Immutable.ImmutableArray<MailInlineImage> itemImages,
            CancellationToken cancellationToken
        ) =>
            throw new InvalidOperationException(
                "render",
                new TestDbException()
            );
    }

    private sealed class TestDbException : DbException;

    private sealed class RefusedNotes : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) =>
            eventData.Context!.ChangeTracker.Entries<OutboxNote>().Any()
                ? throw new TestDbException()
                : ValueTask.FromResult(result);
    }
}

internal sealed class RecordingObserver : IMailOutboxObserver
{
    public List<string> Calls { get; } = [];
    public int Throws { get; set; }
    public bool OnSave { get; init; }

    public Task OnFailedAsync(
        MailOutboxOutcome outcome,
        DbContext context,
        CancellationToken cancellationToken
    ) => Record("failed", context);

    public Task OnUnknownOutcomeAsync(
        MailOutboxOutcome outcome,
        DbContext context,
        CancellationToken cancellationToken
    ) => Record("unknown", context);

    private Task Record(string call, DbContext context)
    {
        lock (Calls)
        {
            if (Throws > 0)
            {
                Throws--;
                Calls.Add("throw");
                context.Add(new OutboxNote { Id = Guid.NewGuid() });
                if (OnSave)
                {
                    // Nobody has this row, so the save refuses its removal.
                    context.Remove(new OutboxNote { Id = Guid.NewGuid() });
                    return Task.CompletedTask;
                }
                throw new InvalidOperationException("observer failed");
            }
            Calls.Add(call);
        }
        context.Add(new OutboxNote { Id = Guid.NewGuid() });
        return Task.CompletedTask;
    }
}

internal sealed class RecordingConnectedTransport : IConnectedMailTransport
{
    public System.Collections.Concurrent.ConcurrentQueue<OutgoingMail> Sent { get; } =
        new();
    public string? Connection { get; private set; }
    public System.Collections.Concurrent.ConcurrentQueue<short?> Databases { get; } =
        new();

    // Returns null to accept the mail or throws to refuse it.
    public Func<short?, MailSubmission?>? Behavior { get; set; }

    public Task<MailSubmission> SubmitAsync(
        string connectionId,
        short? databaseIndex,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        Connection = connectionId;
        Databases.Enqueue(databaseIndex);
        if (Behavior?.Invoke(databaseIndex) is { } custom)
        {
            return Task.FromResult(custom);
        }
        Sent.Enqueue(message);
        return Task.FromResult(
            new MailSubmission(message.MessageId, DateTimeOffset.UnixEpoch)
        );
    }
}

internal sealed class OutboxNote
{
    public Guid Id { get; set; }
}

// A host's own writer: with a recovery it first saves a note that fails, and
// goes on in the same transaction.
internal sealed class HostWriter(IMailOutboxWriter inner, Guid? taken = null)
    : IMailOutboxWriter
{
    public async Task<MailOutboxEnqueueResult> EnqueueAsync(
        MailOutboxItem item,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        if (taken is { } id)
        {
            var note = new OutboxNote { Id = id };
            context.Add(note);
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                context.SaveChangesAsync(cancellationToken)
            );
            context.Entry(note).State = EntityState.Detached;
        }
        return await inner.EnqueueAsync(item, context, cancellationToken);
    }

    public Task<bool> AddMarkerAsync(
        string key,
        DbContext context,
        CancellationToken cancellationToken = default
    ) => inner.AddMarkerAsync(key, context, cancellationToken);

    public Task<IReadOnlySet<string>> ExistingMarkersAsync(
        IReadOnlyList<string> keys,
        DbContext context,
        CancellationToken cancellationToken = default
    ) => inner.ExistingMarkersAsync(keys, context, cancellationToken);
}

internal sealed class WithoutSavepoints(
    IDbContextFactory<MailOutboxContext> inner
) : IDbContextFactory<MailOutboxContext>
{
    public MailOutboxContext CreateDbContext()
    {
        MailOutboxContext context = inner.CreateDbContext();
        context.Database.AutoSavepointsEnabled = false;
        return context;
    }
}

// Fails the first matching update as the default execution strategy reports a
// SQL Server deadlock: an InvalidOperationException around the driver error.
internal sealed class DeadlockOnce(Func<string, bool> hits)
    : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
{
    private int _failed;

    public bool Failed => Volatile.Read(ref _failed) == 1;

    public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
        Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            command.CommandText.StartsWith("UPDATE", StringComparison.Ordinal)
            && hits(command.CommandText)
            && Interlocked.Exchange(ref _failed, 1) == 0
        )
        {
            throw new InvalidOperationException("transient", new Deadlock());
        }
        return ValueTask.FromResult(result);
    }

    private sealed class Deadlock : DbException;
}

// Counts the reads of the sweep, which alone selects the bookkeeping columns
// without the payload, and fails them on demand.
internal sealed class SweepReads
    : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
{
    private int _count;

    public int Count => Volatile.Read(ref _count);

    public bool Failing { get; set; }

    public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command,
        Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
        Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            command.CommandText.Contains(
                "UnknownAttempts",
                StringComparison.Ordinal
            )
            && !command.CommandText.Contains(
                "RenderedPayload",
                StringComparison.Ordinal
            )
        )
        {
            Interlocked.Increment(ref _count);
            if (Failing)
            {
                throw new TimeoutException();
            }
        }
        return ValueTask.FromResult(result);
    }
}

internal sealed class SavepointCounter
    : Microsoft.EntityFrameworkCore.Diagnostics.DbTransactionInterceptor
{
    private int _count;

    public int Count
    {
        get => Volatile.Read(ref _count);
        set => Volatile.Write(ref _count, value);
    }

    public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult> CreatingSavepointAsync(
        System.Data.Common.DbTransaction transaction,
        Microsoft.EntityFrameworkCore.Diagnostics.TransactionEventData eventData,
        Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        Interlocked.Increment(ref _count);
        return ValueTask.FromResult(result);
    }
}
