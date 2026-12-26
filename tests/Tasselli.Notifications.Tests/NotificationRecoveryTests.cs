using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

public sealed class NotificationRecoveryTests
{
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task The_store_registers_its_step_once()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();

        IRecoveryStep step = Step(fixture);

        Assert.Equal("tasselli.notifications", step.Name);
        Assert.Equal(RecoveryStage.Outgoing, step.Stage);
        Assert.True(await step.AppliesAsync(default));
    }

    [Fact]
    public Task Mail_due_by_the_hold_is_dropped_and_later_mail_is_sent() =>
        DroppedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Due_mail_is_dropped_on_the_server() =>
        DroppedAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_digest_is_skipped_when_it_is_due_by_the_hold(bool due)
    {
        await using NotificationStoreFixture fixture = await ReadyAsync();
        await fixture.PublishAsync(Publication("a/1", "d", type: DigestType));
        await DrainAsync(fixture);
        NotificationDigestRecord digest = Assert.Single(
            await AllAsync<NotificationDigestRecord>(fixture)
        );
        DateTimeOffset at = new(digest.DueUtcTicks, TimeSpan.Zero);
        fixture.Clock.Now = at.AddHours(1);

        RecoveryStepResult result = await RunAsync(
            fixture,
            new FakeRecoveryContext { Hold = due ? at : at.AddSeconds(-1) }
        );
        await DrainAsync(fixture);

        Assert.Equal(due ? 1 : 0, result.Counts["digests"]);
        Assert.Equal(due ? 1 : 0, result.Counts["recipients"]);
        Assert.Equal(due ? 0 : 1, fixture.Outbox.Items.Count);
        NotificationDigestRecord after = Assert.Single(
            await AllAsync<NotificationDigestRecord>(fixture)
        );
        Assert.Equal(
            due
                ? NotificationDigestState.Skipped
                : NotificationDigestState.Done,
            after.State
        );
        Assert.Null(after.SubjectAuthority);
        Assert.Null(after.SubjectUserId);
    }

    // A fan-out that stopped before it finished: the delivery is due, the
    // digest that took its recipient is not.
    [Fact]
    public async Task A_later_digest_keeps_what_a_dropped_delivery_gave_it()
    {
        await using NotificationStoreFixture fixture = await ReadyAsync();
        await fixture.PublishAsync(Publication("a/1", "d", type: DigestType));
        await DrainAsync(fixture);
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationDeliveryRecord>()
                .Where(row => row.Channel == NotificationDeliveryChannel.Mail)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.State,
                        NotificationDeliveryState.Leased
                    )
                );
        }

        RecoveryStepResult result = await RunAsync(
            fixture,
            new FakeRecoveryContext { Hold = fixture.Clock.Now }
        );

        Assert.Equal(1, result.Counts["dropped"]);
        Assert.Equal(0, result.Counts["recipients"]);
        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(fixture);
        Assert.Single(fixture.Outbox.Items);
    }

    [Fact]
    public Task A_copy_ends_all_notification_mail_whatever_its_due_time() =>
        CopyAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_copy_ends_notification_mail_on_the_server() =>
        CopyAsync(server: true);

    // A host can map the ticks to a date, and the last instant has to fit.
    [Fact]
    public async Task A_copy_ends_the_rows_of_a_host_that_maps_the_ticks_to_a_date()
    {
        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        DbContextOptions<DatedNotifications> options =
            new DbContextOptionsBuilder<DatedNotifications>()
                .UseSqlite(connection)
                .Options;
        await using (var context = new DatedNotifications(options))
        {
            await context.Database.EnsureCreatedAsync();
            context.Add(
                new NotificationDigestRecord
                {
                    Id = Guid.NewGuid(),
                    DueUtcTicks = FakeRecoveryContext
                        .RestorePoint.AddYears(5)
                        .UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        RecoveryStepResult result = await new NotificationRecovery(
            _ => new(new DatedNotifications(options)),
            TimeProvider.System
        ).RunAsync(
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy },
            default
        );

        Assert.Equal(1, result.Counts["digests"]);
    }

    [Fact]
    public async Task A_step_stopped_between_two_pages_goes_on()
    {
        const int Rows = 600;
        await using NotificationStoreFixture fixture = await ReadyAsync();
        long now = fixture.Clock.Now.UtcTicks;
        await using (DbContext context = fixture.Open(0))
        {
            NotificationDeliveryRecord[] deliveries =
            [
                .. Enumerable
                    .Range(0, Rows)
                    .Select(_ => new NotificationDeliveryRecord
                    {
                        Id = Guid.NewGuid(),
                        NotificationId = Guid.NewGuid(),
                        Channel = NotificationDeliveryChannel.Mail,
                        DueUtcTicks = now,
                    }),
            ];
            context.AddRange(deliveries);
            await context.SaveChangesAsync();
            await AddRecipientsAsync(fixture, deliveries[0].Id, 1);
        }

        // Two calls for the recipients, then the first page of deliveries:
        // the run stops after the recipients and one page.
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            RunAsync(
                fixture,
                new FakeRecoveryContext
                {
                    Hold = fixture.Clock.Now,
                    LoseLeaseAt = 4,
                }
            )
        );
        RecoveryStepResult result = await RunAsync(
            fixture,
            new FakeRecoveryContext { Hold = fixture.Clock.Now }
        );

        Assert.Equal(Rows - 500, result.Counts["dropped"]);
        Assert.Equal(0, result.Counts["recipients"]);
        Assert.All(await AllAsync<NotificationDeliveryRecord>(fixture), row =>
            Assert.Equal(NotificationDeliveryState.Dropped, row.State)
        );
        Assert.All(await AllAsync<NotificationRecipientRecord>(fixture), row =>
            Assert.Equal(NotificationRecipientState.Skipped, row.State)
        );
    }

    private static async Task CopyAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await ReadyAsync(server);
        await fixture.PublishAsync(Publication("a/1", "d", type: DigestType));
        await DrainAsync(fixture);
        fixture.Clock.Advance(TimeSpan.FromDays(30));
        await fixture.PublishAsync(Publication("a/1", "waiting"));
        await AddRecipientsAsync(
            fixture,
            await DeliveryAsync(fixture, "waiting"),
            1
        );
        // Under a delivery that already ended.
        await AddRecipientsAsync(fixture, Guid.NewGuid(), 1);
        fixture.Clock.Advance(TimeSpan.FromDays(-30));

        RecoveryStepResult result = await RunAsync(
            fixture,
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );

        Assert.Equal(1, result.Counts["dropped"]);
        Assert.Equal(1, result.Counts["digests"]);
        Assert.Equal(3, result.Counts["recipients"]);
        Assert.All(await AllAsync<NotificationRecipientRecord>(fixture), row =>
            Assert.Equal(NotificationRecipientState.Skipped, row.State)
        );
        fixture.Clock.Advance(TimeSpan.FromDays(60));
        await DrainAsync(fixture);
        Assert.Empty(fixture.Outbox.Items);
    }

    private static async Task DroppedAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await ReadyAsync(server);
        await fixture.PublishAsync(Publication("a/1", "held"));
        DateTimeOffset hold = fixture.Clock.Now;
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.PublishAsync(Publication("a/1", "later"));
        Guid held = await DeliveryAsync(fixture, "held");
        await AddRecipientsAsync(fixture, held, 1);
        fixture.Clock.Advance(TimeSpan.FromHours(1));

        RecoveryStepResult planned = await RunAsync(
            fixture,
            new FakeRecoveryContext { Apply = false, Hold = hold }
        );
        RecoveryStepResult result = await RunAsync(
            fixture,
            new FakeRecoveryContext { Hold = hold }
        );
        RecoveryStepResult again = await RunAsync(
            fixture,
            new FakeRecoveryContext { Hold = hold }
        );

        Assert.Equal(RecoveryOutcome.WouldChange, planned.Outcome);
        Assert.Equal(1, planned.Counts["dropped"]);
        Assert.Equal(1, planned.Counts["recipients"]);
        Assert.Equal(1, result.Counts["dropped"]);
        Assert.Equal(1, result.Counts["recipients"]);
        Assert.Equal(0, again.Counts["dropped"]);
        NotificationDeliveryRecord ended = (
            await AllAsync<NotificationDeliveryRecord>(fixture)
        ).Single(row => row.Id == held);
        Assert.Equal(NotificationDeliveryState.Dropped, ended.State);
        Assert.Equal(fixture.Clock.Now.UtcTicks, ended.DueUtcTicks);
        Assert.Null(ended.LastError);
        Assert.Null(ended.LeaseToken);
        Assert.Null(ended.Cursor);
        Assert.Null(ended.SnapshotAddress);
        // Realtime notices are not mail: both stay as they were.
        Assert.Equal(
            2,
            (await AllAsync<NotificationDeliveryRecord>(fixture)).Count(row =>
                row.Channel == NotificationDeliveryChannel.Realtime
                && row.State == NotificationDeliveryState.Pending
            )
        );
        await DrainAsync(fixture);
        Assert.Single(fixture.Outbox.Items);
    }

    private static async Task<NotificationStoreFixture> ReadyAsync(
        bool server = false
    )
    {
        NotificationStoreFixture fixture = await CreateAsync(server);
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        return fixture;
    }

    private static IRecoveryStep Step(NotificationStoreFixture fixture) =>
        Assert.Single(fixture.Services.GetServices<IRecoveryStep>());

    private static Task<RecoveryStepResult> RunAsync(
        NotificationStoreFixture fixture,
        RecoveryContext run
    ) => Step(fixture).RunAsync(run, default);

    private static async Task DrainAsync(NotificationStoreFixture fixture)
    {
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    private static async Task<T[]> AllAsync<T>(NotificationStoreFixture fixture)
        where T : class
    {
        await using DbContext context = fixture.Open(0);
        return await context.Set<T>().AsNoTracking().ToArrayAsync();
    }

    private static async Task<Guid> DeliveryAsync(
        NotificationStoreFixture fixture,
        string source
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                row.Channel == NotificationDeliveryChannel.Mail
                && context
                    .Set<NotificationRecord>()
                    .Any(item =>
                        item.Id == row.NotificationId
                        && item.SourceKey == source
                    )
            )
            .Select(row => row.Id)
            .SingleAsync();
    }

    private static async Task AddRecipientsAsync(
        NotificationStoreFixture fixture,
        Guid delivery,
        int count
    )
    {
        await using DbContext context = fixture.Open(0);
        context.AddRange(
            Enumerable
                .Range(0, count)
                .Select(index => new NotificationRecipientRecord
                {
                    Id = Guid.NewGuid(),
                    DeliveryId = delivery,
                    SubjectKey = "subject-" + index,
                    Mode = NotificationRecipientMode.Immediate,
                })
        );
        await context.SaveChangesAsync();
    }
}

internal sealed class DatedNotifications(
    DbContextOptions<DatedNotifications> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliNotifications();
        modelBuilder
            .Entity<NotificationDeliveryRecord>()
            .Property(row => row.DueUtcTicks)
            .HasConversion(ticks => new DateTime(ticks), date => date.Ticks);
        modelBuilder
            .Entity<NotificationDigestRecord>()
            .Property(row => row.DueUtcTicks)
            .HasConversion(ticks => new DateTime(ticks), date => date.Ticks);
    }
}
