using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

public sealed class MailRecoveryTests
{
    private static readonly DateTimeOffset Hold = MailOutboxFixture.Start;

    [Fact]
    public async Task The_outbox_registers_its_two_steps_once()
    {
        await using var fixture = new MailOutboxFixture();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
                services.AddTasselliMailOutbox<MailOutboxContext>(_ => { })
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        IRecoveryStep[] steps =
        [
            .. scope.ServiceProvider.GetServices<IRecoveryStep>(),
        ];

        Assert.Equal(
            ["tasselli.mail.keys", "tasselli.mail"],
            steps.Select(step => step.Name)
        );
        Assert.Equal(
            [RecoveryStage.Keys, RecoveryStage.Outgoing],
            steps.Select(step => step.Stage)
        );
        foreach (IRecoveryStep step in steps)
        {
            Assert.True(await step.AppliesAsync(default));
        }
    }

    [Fact]
    public Task Mail_due_by_the_hold_is_held_and_the_worker_sends_only_the_rest() =>
        HeldAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Held_mail_stays_on_the_server() => HeldAsync(server: true);

    [Fact]
    public Task A_copy_ends_unfinished_mail_and_empties_the_rest() =>
        CopyAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_copy_ends_mail_on_the_server() => CopyAsync(server: true);

    [Theory]
    [InlineData(RecoveryPurpose.Production, "held")]
    [InlineData(RecoveryPurpose.Copy, "ended")]
    public async Task A_step_stopped_between_two_pages_goes_on(
        RecoveryPurpose purpose,
        string count
    )
    {
        const int Rows = 600;
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            context.AddRange(
                Enumerable
                    .Range(0, Rows)
                    .Select(_ => new MailOutboxRecord
                    {
                        Id = Guid.NewGuid(),
                        State = MailOutboxState.Pending,
                        DueUtcTicks = Hold.UtcTicks,
                    })
            );
            await context.SaveChangesAsync();
        }
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );

        // In a copy the finished rows take the first call, which finds none.
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            RunAsync(
                provider,
                new FakeRecoveryContext
                {
                    Hold = Hold,
                    Purpose = purpose,
                    LoseLeaseAt = purpose == RecoveryPurpose.Copy ? 3 : 2,
                }
            )
        );
        RecoveryStepResult result = await RunAsync(
            provider,
            new FakeRecoveryContext { Hold = Hold, Purpose = purpose }
        );

        Assert.Equal(Rows - 500, result.Counts[count]);
    }

    [Theory]
    [InlineData(0, false, RecoveryOutcome.Done, 0)]
    [InlineData(1, false, RecoveryOutcome.Done, 1)]
    [InlineData(2, false, RecoveryOutcome.Failed, 2)]
    [InlineData(2, true, RecoveryOutcome.Done, 2)]
    public async Task The_keys_step_fails_when_no_protected_row_can_be_read(
        int lost,
        bool accept,
        RecoveryOutcome outcome,
        int unreadable
    )
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using ServiceProvider earlier = fixture.Services(
            new RecordingTransport(),
            protector: new DataProtectionSecretProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport()
        );
        for (int index = 0; index < 2; index++)
        {
            await EnqueueAsync(
                (
                    index < lost ? earlier : provider
                ).GetRequiredService<IMailOutbox>(),
                "a"
            );
        }

        RecoveryStepResult result = await RunAsync(
            provider,
            new FakeRecoveryContext
            {
                With = new(FakeRecoveryContext.RestorePoint, "ops:restore")
                {
                    Apply = true,
                    AcceptUnreadableKeys = accept,
                },
            },
            "tasselli.mail.keys"
        );

        Assert.Equal(outcome, result.Outcome);
        Assert.Equal(unreadable, result.Counts["unreadable"]);
        Assert.Equal(2 - unreadable, result.Counts["read"]);
    }

    // It may have been sent before the restore, so nobody hears that it failed
    // when the operator sends it again and the server refuses it.
    [Fact]
    public async Task Held_mail_that_fails_later_still_has_an_unknown_outcome()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(MailFailure.Rejected),
        };
        var observer = new RecordingObserver();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult again = await EnqueueAsync(outbox, "a");
        MailEnqueueResult dropped = await EnqueueAsync(outbox, "b");
        await RunAsync(provider, Run());

        await outbox.RequeueUnknownAsync(again.ItemId);
        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        // A person decided, so this one ends as failed.
        Assert.True(await outbox.AbandonUnknownAsync(dropped.ItemId));

        Assert.Equal(1, transport.Count(again.MessageId));
        Assert.Equal(["unknown"], observer.Calls);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Dictionary<Guid, MailOutboxState> states = await context
            .Set<MailOutboxRecord>()
            .ToDictionaryAsync(row => row.Id, row => row.State);
        Assert.Equal(MailOutboxState.UnknownOutcome, states[again.ItemId]);
        Assert.Equal(MailOutboxState.Failed, states[dropped.ItemId]);
    }

    // As every mail that may have been sent: the row stays, without the person.
    [Theory]
    [InlineData(false, MailOutboxState.UnknownOutcome)]
    [InlineData(true, MailOutboxState.Cancelled)]
    public async Task An_erasure_keeps_the_row_of_held_mail(
        bool requeued,
        MailOutboxState state
    )
    {
        const string address = "ada@example.test";
        await using var mail = new MailHarness(postgres: false);
        await mail.InitializeAsync();
        Guid id = await mail.EnqueueAsync(address);
        await new MailRecovery(
            _ => new(mail.Fixture.CreateDbContext()),
            mail.Fixture.Clock
        ).RunAsync(Run(), default);
        if (requeued)
        {
            await mail.Outbox.RequeueUnknownAsync(id);
        }

        await mail.EraseAsync(mail.Scope(address));

        await using MailOutboxContext context = mail.Fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Equal(state, row.State);
        Assert.NotEqual(address, row.Recipient);
        Assert.Null(row.Payload);
    }

    private static async Task HeldAsync(bool server)
    {
        await using var fixture = new MailOutboxFixture(server);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        var observer = new RecordingObserver();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult atHold = await EnqueueAsync(outbox, "a");
        MailEnqueueResult leased = await EnqueueAsync(outbox, "b");
        MailEnqueueResult submitting = await EnqueueAsync(outbox, "c");
        MailEnqueueResult later = await EnqueueAsync(outbox, "d");
        await SetAsync(fixture, atHold, MailOutboxState.Pending, Hold);
        await SetAsync(
            fixture,
            leased,
            MailOutboxState.Leased,
            Hold.AddHours(-1)
        );
        await SetAsync(
            fixture,
            submitting,
            MailOutboxState.Submitting,
            Hold.AddHours(-2)
        );
        await SetAsync(
            fixture,
            later,
            MailOutboxState.Pending,
            Hold.AddSeconds(1)
        );
        // An observer call that was still waiting.
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == submitting.ItemId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.NotifyPending, true)
                );
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        DateTimeOffset recovered = fixture.Clock.GetUtcNow();
        var dry = new FakeRecoveryContext { Apply = false, Hold = Hold };

        RecoveryStepResult planned = await RunAsync(provider, dry);
        RecoveryStepResult result = await RunAsync(provider, Run());
        RecoveryStepResult again = await RunAsync(provider, Run());

        Assert.Equal(RecoveryOutcome.WouldChange, planned.Outcome);
        Assert.Equal(3, planned.Counts["held"]);
        Assert.Equal(1, planned.Counts["later"]);
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(3, result.Counts["held"]);
        Assert.Equal(1, result.Counts["later"]);
        Assert.Equal(0, again.Counts["held"]);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            foreach (
                MailOutboxRecord row in await context
                    .Set<MailOutboxRecord>()
                    .Where(row => row.Id != later.ItemId)
                    .ToArrayAsync()
            )
            {
                Assert.Equal(MailOutboxState.UnknownOutcome, row.State);
                Assert.Equal(recovered.UtcTicks, row.CompletedUtcTicks);
                Assert.False(row.NotifyPending);
                Assert.Equal("Recovery.Held", row.LastError);
                Assert.Equal(1, row.UnknownAttempts);
                Assert.NotNull(row.Payload);
            }
        }
        MailOutboxDispatcher<MailOutboxContext> dispatcher =
            provider.GetRequiredService<
                MailOutboxDispatcher<MailOutboxContext>
            >();

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        Assert.Equal(later.MessageId, Assert.Single(transport.Sent).MessageId);
        Assert.DoesNotContain("unknown", observer.Calls);
        Assert.Equal(
            MailRequeueResult.Requeued,
            await outbox.RequeueUnknownAsync(atHold.ItemId)
        );
        Assert.True(await outbox.AbandonUnknownAsync(leased.ItemId));
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(1, transport.Count(atHold.MessageId));
        Assert.Equal(2, transport.Sent.Count);
    }

    private static async Task CopyAsync(bool server)
    {
        await using var fixture = new MailOutboxFixture(server);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport();
        var observer = new RecordingObserver();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailOutboxObserver>(observer)
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        MailEnqueueResult pending = await EnqueueAsync(outbox, "a");
        MailEnqueueResult later = await EnqueueAsync(outbox, "b");
        MailEnqueueResult unknown = await EnqueueAsync(outbox, "c");
        MailEnqueueResult failed = await EnqueueAsync(outbox, "d");
        await SetAsync(
            fixture,
            later,
            MailOutboxState.Pending,
            Hold.AddDays(9)
        );
        await SetAsync(fixture, unknown, MailOutboxState.UnknownOutcome, Hold);
        await SetAsync(fixture, failed, MailOutboxState.Failed, Hold);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .Where(row =>
                    row.Id == unknown.ItemId || row.Id == failed.ItemId
                )
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.NotifyPending, true)
                        .SetProperty(row => row.CompletedUtcTicks, 1L)
                );
        }

        // Its payload is gone already, its observer call is not.
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == failed.ItemId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Payload, (byte[]?)null)
                );
        }

        RecoveryStepResult result = await RunAsync(
            provider,
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );

        Assert.Equal(2, result.Counts["ended"]);
        Assert.Equal(2, result.Counts["cleared"]);
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            Dictionary<Guid, MailOutboxRecord> rows = await context
                .Set<MailOutboxRecord>()
                .ToDictionaryAsync(row => row.Id);
            Assert.Equal(MailOutboxState.Cancelled, rows[pending.ItemId].State);
            Assert.Equal(MailOutboxState.Cancelled, rows[later.ItemId].State);
            Assert.Equal(
                MailOutboxState.UnknownOutcome,
                rows[unknown.ItemId].State
            );
            Assert.Equal(MailOutboxState.Failed, rows[failed.ItemId].State);
            Assert.All(rows.Values, row =>
            {
                Assert.Null(row.Payload);
                Assert.Null(row.RenderedPayload);
                Assert.False(row.NotifyPending);
                Assert.NotNull(row.CompletedUtcTicks);
            });
        }
        Assert.Equal(
            MailRequeueResult.PayloadPurged,
            await outbox.RequeueUnknownAsync(unknown.ItemId)
        );
        MailOutboxDispatcher<MailOutboxContext> dispatcher =
            provider.GetRequiredService<
                MailOutboxDispatcher<MailOutboxContext>
            >();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await dispatcher.DispatchOnceAsync();
        Assert.Empty(transport.Sent);
        Assert.Empty(observer.Calls);
    }

    private static FakeRecoveryContext Run() => new() { Hold = Hold };

    private static Task<MailEnqueueResult> EnqueueAsync(
        IMailOutbox outbox,
        string name
    ) =>
        outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item(name + "@example.test")
        );

    private static async Task SetAsync(
        MailOutboxFixture fixture,
        MailEnqueueResult item,
        MailOutboxState state,
        DateTimeOffset due
    )
    {
        await using MailOutboxContext context = fixture.CreateDbContext();
        IQueryable<MailOutboxRecord> row = context
            .Set<MailOutboxRecord>()
            .Where(row => row.Id == item.ItemId);
        await row.ExecuteUpdateAsync(update =>
            update
                .SetProperty(row => row.State, state)
                .SetProperty(row => row.DueUtcTicks, due.UtcTicks)
        );
    }

    private static async Task<RecoveryStepResult> RunAsync(
        ServiceProvider provider,
        RecoveryContext run,
        string name = "tasselli.mail"
    )
    {
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetServices<IRecoveryStep>()
            .Single(step => step.Name == name)
            .RunAsync(run, default);
    }
}
