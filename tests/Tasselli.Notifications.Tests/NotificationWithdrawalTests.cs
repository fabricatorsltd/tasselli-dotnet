using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The host withdraws what it published about one thing.
public sealed class NotificationWithdrawalTests
{
    private const string Scope = "a/1";
    private const string Order = "order-42";
    private const string PushType = "helpdesk.push.assigned";
    private static readonly TenantDatabase Database = new(0);

    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void The_call_adds_one_nullable_column_and_its_index(string provider)
    {
        using var before = new PlainModel(Options(provider));
        using var after = new KeyedModel(Options(provider));
        IReadOnlyList<MigrationOperation> operations = after
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel(),
                after.GetService<IDesignTimeModel>().Model.GetRelationalModel()
            );

        Assert.Equal(2, operations.Count);
        AddColumnOperation column = Assert.IsType<AddColumnOperation>(
            operations[0]
        );
        Assert.Equal(
            ("notifications", "WithdrawalKey", 64, true),
            (column.Table, column.Name, column.MaxLength, column.IsNullable)
        );
        CreateIndexOperation index = Assert.IsType<CreateIndexOperation>(
            operations[1]
        );
        Assert.Equal(["WithdrawalKey"], index.Columns);
        Assert.False(index.IsUnique);
        Assert.Null(index.Filter);
    }

    [Fact]
    public void The_call_is_refused_before_the_table_and_twice()
    {
        var model = new ModelBuilder();
        Assert.Throws<InvalidOperationException>(() =>
            model.ApplyTasselliNotificationWithdrawal()
        );
        model
            .ApplyTasselliNotifications()
            .ApplyTasselliNotificationWithdrawal();
        Assert.Throws<InvalidOperationException>(() =>
            model.ApplyTasselliNotificationWithdrawal()
        );
    }

    [Fact]
    public Task What_was_withdrawn_leaves_every_inbox() =>
        InboxesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task What_was_withdrawn_leaves_every_inbox_on_the_server() =>
        InboxesAsync(server: true);

    [Fact]
    public Task A_rollback_or_no_save_withdraws_nothing() =>
        RolledBackAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_rollback_or_no_save_withdraws_nothing_on_the_server() =>
        RolledBackAsync(server: true);

    [Fact]
    public Task The_same_source_key_is_new_again() =>
        PublishedAgainAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_same_source_key_is_new_again_on_the_server() =>
        PublishedAgainAsync(server: true);

    [Fact]
    public Task Two_withdrawals_at_the_same_moment_are_harmless() =>
        TwiceAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Two_withdrawals_at_the_same_moment_are_harmless_on_the_server() =>
        TwiceAsync(server: true);

    [Fact]
    public Task A_large_mail_stops_and_takes_back_what_waits() =>
        MailStopsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_large_mail_stops_and_takes_back_what_waits_on_the_server() =>
        MailStopsAsync(server: true);

    [Fact]
    public Task A_digest_leaves_out_what_was_withdrawn() =>
        DigestAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_digest_leaves_out_what_was_withdrawn_on_the_server() =>
        DigestAsync(server: true);

    [Fact]
    public Task A_push_that_waits_is_not_sent() => PushAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_push_that_waits_is_not_sent_on_the_server() =>
        PushAsync(server: true);

    [Fact]
    public Task The_purge_waits_for_what_is_left_to_do() =>
        PurgedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_purge_waits_for_what_is_left_to_do_on_the_server() =>
        PurgedAsync(server: true);

    [Fact]
    public Task The_outbox_of_Tasselli_gives_back_the_mail_that_waits() =>
        OutboxAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_outbox_of_Tasselli_gives_back_the_mail_that_waits_on_the_server() =>
        OutboxAsync(server: true);

    [Fact]
    public Task An_erasure_passes_over_what_was_withdrawn_and_removed() =>
        ErasedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_erasure_passes_over_what_was_withdrawn_and_removed_on_the_server() =>
        ErasedAsync(server: true);

    [Fact]
    public Task A_recovery_leaves_it_withdrawn() =>
        RecoveredAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_recovery_leaves_it_withdrawn_on_the_server() =>
        RecoveredAsync(server: true);

    // The strategy of the host runs the transaction again on one context, whose
    // tracked rows say that the first try was saved.
    [Fact]
    public async Task A_transaction_that_runs_again_withdraws_and_publishes()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        Guid first = (await fixture.PublishAsync(Keyed("s-1"))).NotificationId;
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        var commit = new FailingCommit();
        await using var context = new KeyedContext(
            new DbContextOptionsBuilder<TenantStoreContext>()
                .UseSqlite(
                    fixture.Open(0).Database.GetConnectionString(),
                    sqlite =>
                        sqlite.ExecutionStrategy(
                            dependencies => new RetryingStrategy(dependencies)
                        )
                )
                .AddInterceptors(commit)
                .Options
        );
        commit.Arm();
        var tries = new List<(int Withdrawn, bool Old, bool New)>();

        await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync();
                int withdrawn = await WithdrawAsync(fixture, context);
                InboxPublishResult old = await fixture.Writer.PublishAsync(
                    Keyed("s-1"),
                    context
                );
                InboxPublishResult other = await fixture.Writer.PublishAsync(
                    Keyed("s-2"),
                    context
                );
                tries.Add((withdrawn, old.Duplicate, other.Duplicate));
                await context.SaveChangesAsync();
                await transaction.CommitAsync();
            });

        Assert.Equal([(1, false, false), (1, false, false)], tries);
        InboxItem[] items =
        [
            .. (await fixture.Inbox.ListAsync(ada, Scope, null, 10)).Items,
        ];
        Assert.Equal(2, items.Length);
        Assert.DoesNotContain(items, item => item.Id == first);
    }

    // It expires while the transaction of the host runs.
    [Fact]
    public async Task The_purge_does_not_take_what_a_withdrawal_just_read()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        await fixture.PublishAsync(
            Keyed("s-1") with
            {
                Lifetime = TimeSpan.FromDays(1),
            }
        );
        await DrainAsync(fixture);
        fixture.Clock.Advance(TimeSpan.FromHours(23.9));
        await using DbContext context = fixture.Open(0);
        Assert.Equal(1, await WithdrawAsync(fixture, context));
        fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        await Dispatcher(fixture).MaintainAsync(Database, default);

        await context.SaveChangesAsync();

        // Without a withdrawal it goes an hour later.
        await fixture.PublishAsync(
            Keyed("s-2") with
            {
                Lifetime = TimeSpan.FromDays(1),
            }
        );
        await DrainAsync(fixture);
        fixture.Clock.Advance(TimeSpan.FromHours(25));
        await Dispatcher(fixture).MaintainAsync(Database, default);
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>());
    }

    [Fact]
    public async Task An_erasure_leaves_no_delivery_of_a_withdrawal_beside_it()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        await fixture.PublishAsync(Keyed("s-1"));
        bool withdrawn = false;
        fixture.Commands.AfterNonQuery = async command =>
        {
            if (
                command.CommandText.StartsWith(
                    "DELETE FROM \"notification_deliveries\"",
                    StringComparison.Ordinal
                )
            )
            {
                fixture.Commands.AfterNonQuery = null;
                withdrawn = await SaveWithdrawalAsync(fixture) == 1;
            }
        };

        await EraseAsync(fixture, Subject(1));

        Assert.True(withdrawn);
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>());
        Assert.Equal(0, await fixture.CountAsync<NotificationDeliveryRecord>());
    }

    [Fact]
    public async Task The_mail_of_a_type_that_allows_mail_no_more_is_taken_back()
    {
        await using NotificationStoreFixture fixture = await StartAsync(
            extra: services =>
                services.AddTasselliNotificationTypes(types =>
                    types.Add("helpdesk.inapp", type =>
                        type.Catalog(App, "closed.title", "closed.text")
                            .Allow(InboxChannel.InApp)
                    )
                )
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        int cancelled = 0;
        fixture.Outbox.Cancel = _ =>
        {
            cancelled++;
            return Task.FromResult(true);
        };
        await fixture.PublishAsync(Keyed("s-1"));
        await DrainAsync(fixture);
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Type, "helpdesk.inapp")
                );
        }

        await SaveWithdrawalAsync(fixture);
        await DrainAsync(fixture);

        Assert.Equal(1, cancelled);
    }

    [Fact]
    public async Task A_node_whose_clock_is_behind_does_not_show_it()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        await fixture.PublishAsync(Keyed("s-1"));
        await SaveWithdrawalAsync(fixture);

        fixture.Clock.Advance(TimeSpan.FromMinutes(-5));

        Assert.Equal(0, (await fixture.Inbox.UnreadAsync(ada, Scope)).Unread);
    }

    [Fact]
    public async Task A_notification_added_and_withdrawn_before_the_save_is_never_there()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        await using DbContext context = fixture.Open(0);
        await fixture.Writer.PublishAsync(
            Keyed("s-1") with
            {
                Mentions = [Subject(2)],
            },
            context
        );
        await fixture.Writer.PublishAsync(Keyed("s-2", "order-7"), context);

        Assert.Equal(1, await WithdrawAsync(fixture, context));
        Assert.False(
            (await fixture.Writer.PublishAsync(Keyed("s-1"), context)).Duplicate
        );
        Assert.Equal(1, await WithdrawAsync(fixture, context));
        await context.SaveChangesAsync();

        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
        Assert.Equal(1, await fixture.CountAsync<NotificationTextRecord>());
        Assert.Equal(0, await fixture.CountAsync<NotificationMentionRecord>());
        Assert.Equal(2, await fixture.CountAsync<NotificationDeliveryRecord>());
    }

    [Fact]
    public async Task Only_the_app_the_scope_and_the_key_it_was_published_with_match()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        await fixture.PublishAsync(Keyed("s-1"));
        await using DbContext context = fixture.Open(0);

        foreach (
            (string scope, string app, string key) in new[]
            {
                ("a/2", App, Order),
                (Scope, "other", Order),
                (Scope, App, "ORDER-42"),
                (Scope, App, "order-4"),
                (Scope, App, "s-1"),
            }
        )
        {
            Assert.Equal(
                0,
                await fixture.Writer.WithdrawAsync(scope, app, key, context)
            );
        }
        Assert.False(context.ChangeTracker.HasChanges());
        Assert.Equal(1, await WithdrawAsync(fixture, context));
    }

    [Fact]
    public async Task A_wrong_call_is_refused_and_quotes_no_key()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        await using DbContext context = fixture.Open(0);
        foreach (
            (string scope, string app, string key) in new[]
            {
                ("", App, Order),
                (NotificationKeys.AccountScope, App, Order),
                (Scope, "Not An App", Order),
                (Scope, App, " "),
                (Scope, App, new string('k', 201)),
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                fixture.Writer.WithdrawAsync(scope, app, key, context)
            );
        }
        ArgumentException refused = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                fixture.Writer.PublishAsync(Keyed("s-1", "secret\n"), context)
        );
        Assert.DoesNotContain(
            "secret",
            refused.Message + Keyed("s-1", "secret"),
            StringComparison.Ordinal
        );
    }

    // Nothing changes for a host that does not make the call, and one that
    // forgot it hears of it.
    [Fact]
    public async Task Without_the_column_the_key_is_refused_and_nothing_asks_for_it()
    {
        await using NotificationStoreFixture fixture =
            await NotificationStoreFixture.CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Commands.Recording = true;
        await fixture.PublishAsync(Publication(Scope, "s-1"));
        await DrainAsync(fixture);

        Assert.Single(fixture.Outbox.Items);
        Assert.DoesNotContain(fixture.Commands.Executed, command =>
            command.Text.Contains("WithdrawalKey", StringComparison.Ordinal)
        );
        await using DbContext context = fixture.Open(0);
        InvalidOperationException[] errors =
        [
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                WithdrawAsync(fixture, context)
            ),
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                fixture.Writer.PublishAsync(Keyed("s-2"), context)
            ),
        ];
        Assert.All(errors, error =>
            Assert.Contains(
                "ApplyTasselliNotificationWithdrawal",
                error.Message,
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task A_context_of_another_database_is_refused()
    {
        await using NotificationStoreFixture fixture =
            await NotificationStoreFixture.CreateAsync(
                tenants: true,
                context: options => new KeyedContext(options)
            );
        await using DbContext context = fixture.Open(2);

        NotificationException error =
            await Assert.ThrowsAsync<NotificationException>(() =>
                WithdrawAsync(fixture, context)
            );
        Assert.Equal(NotificationErrors.WrongStore, error.Code);
    }

    // The mail left the outbox before the withdrawal, or the outbox of the host
    // cannot take one back.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_mail_that_cannot_be_taken_back_ends_the_work(
        bool supported
    )
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Outbox.Cancel = supported ? _ => Task.FromResult(false) : null;
        await fixture.PublishAsync(Keyed("s-1"));
        await DrainAsync(fixture);
        await SaveWithdrawalAsync(fixture);

        await DrainAsync(fixture);

        Assert.DoesNotContain(
            await RowsAsync<NotificationDeliveryRecord>(fixture),
            row =>
                row.State
                    is NotificationDeliveryState.Pending
                        or NotificationDeliveryState.Leased
        );
    }

    [Fact]
    public async Task An_outbox_that_fails_is_asked_again()
    {
        await using NotificationStoreFixture fixture = await StartAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        int asked = 0;
        fixture.Outbox.Cancel = _ =>
            ++asked == 1
                ? throw new InvalidOperationException("down")
                : Task.FromResult(true);
        await fixture.PublishAsync(Keyed("s-1"));
        await DrainAsync(fixture);
        await SaveWithdrawalAsync(fixture);

        await DrainAsync(fixture);
        Assert.Equal(1, asked);
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        await DrainAsync(fixture);

        Assert.Equal(2, asked);
        Assert.Null(
            Assert
                .Single(await RowsAsync<NotificationRecipientRecord>(fixture))
                .MailItemId
        );
    }

    [Fact]
    public async Task A_withdrawal_and_its_mails_are_counted()
    {
        var seen = new ConcurrentQueue<string>();
        using MeterListener listener = Listen(seen);
        await using NotificationStoreFixture fixture = await StartAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Outbox.Cancel = _ => Task.FromResult(true);
        await fixture.PublishAsync(Keyed("s-1"));
        await DrainAsync(fixture);
        await using (DbContext context = fixture.Open(0))
        {
            // Never saved.
            await WithdrawAsync(fixture, context);
        }
        Assert.Empty(seen);

        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await SaveWithdrawalAsync(fixture);
        await DrainAsync(fixture);

        Assert.Equal(
            [
                "tasselli.notifications.mail.cancelled 1",
                "tasselli.notifications.withdrawn 1",
            ],
            seen.Order(StringComparer.Ordinal)
        );
    }

    private static async Task InboxesAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        var team = new InboxGroup("team", fixture.Clock.Now);
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        ClaimsPrincipal bob = fixture.Access.Reader(
            "bob",
            Scope,
            Subject(2),
            null,
            team
        );
        await fixture.PublishAsync(Keyed("placed"));
        await fixture.PublishAsync(
            Keyed("team") with
            {
                Audience = InboxAudience.ForGroup("team"),
            }
        );
        Guid other = (
            await fixture.PublishAsync(Keyed("other", "order-7"))
        ).NotificationId;
        await DrainAsync(fixture);
        fixture.Channel.Notices.Clear();
        // Far past the backlog of the realtime notices.
        fixture.Clock.Advance(TimeSpan.FromDays(3));

        Assert.Equal(2, await SaveWithdrawalAsync(fixture));

        InboxPage page = await fixture.Inbox.ListAsync(ada, Scope, null, 10);
        Assert.Equal(other, Assert.Single(page.Items).Id);
        Assert.Equal(1, page.Unread);
        Assert.Empty(
            (await fixture.Inbox.ListAsync(bob, Scope, null, 10)).Items
        );
        Assert.Equal(0, (await fixture.Inbox.UnreadAsync(bob, Scope)).Unread);
        // The open inboxes hear of it, once.
        await DrainAsync(fixture);
        Assert.Equal(
            [InboxAudienceKind.Subject, InboxAudienceKind.Group],
            fixture.Channel.Notices.Select(item => item.AudienceKind).Order()
        );
        // Nothing is left.
        Assert.Equal(0, await SaveWithdrawalAsync(fixture));
        await DrainAsync(fixture);
        Assert.Equal(2, fixture.Channel.Notices.Count);
    }

    private static async Task RolledBackAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        await fixture.PublishAsync(Keyed("s-1"));
        int deliveries = await fixture.CountAsync<NotificationDeliveryRecord>();
        await using (DbContext context = fixture.Open(0))
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            Assert.Equal(1, await WithdrawAsync(fixture, context));
            await context.SaveChangesAsync();
            Assert.Equal(0, await WithdrawAsync(fixture, context));
            await transaction.RollbackAsync();
        }
        await using (DbContext context = fixture.Open(0))
        {
            Assert.Equal(1, await WithdrawAsync(fixture, context));
            // Twice before the save.
            Assert.Equal(0, await WithdrawAsync(fixture, context));
        }

        Assert.Equal(1, (await fixture.Inbox.UnreadAsync(ada, Scope)).Unread);
        Assert.Equal(
            deliveries,
            await fixture.CountAsync<NotificationDeliveryRecord>()
        );
        Assert.True((await fixture.PublishAsync(Keyed("s-1"))).Duplicate);
    }

    private static async Task PublishedAgainAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        InboxPublishResult first = await fixture.PublishAsync(Keyed("s-1"));
        // In one save.
        await using (DbContext context = fixture.Open(0))
        {
            Assert.Equal(1, await WithdrawAsync(fixture, context));
            InboxPublishResult again = await fixture.Writer.PublishAsync(
                Keyed("s-1"),
                context
            );
            Assert.False(again.Duplicate);
            await context.SaveChangesAsync();
        }
        InboxPage page = await fixture.Inbox.ListAsync(ada, Scope, null, 10);
        Guid second = Assert.Single(page.Items).Id;
        Assert.NotEqual(first.NotificationId, second);

        // And later.
        Assert.Equal(1, await SaveWithdrawalAsync(fixture));
        Assert.False((await fixture.PublishAsync(Keyed("s-1"))).Duplicate);
        await DrainAsync(fixture);
        page = await fixture.Inbox.ListAsync(ada, Scope, null, 10);
        Assert.NotEqual(second, Assert.Single(page.Items).Id);
        Assert.Equal(1, page.Unread);
    }

    private static async Task TwiceAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        await fixture.PublishAsync(Keyed("s-1"));
        await using DbContext late = fixture.Open(0);
        Assert.Equal(1, await WithdrawAsync(fixture, late));

        // The other one commits, is delivered and the purge runs meanwhile.
        Assert.Equal(1, await SaveWithdrawalAsync(fixture));
        await DrainAsync(fixture);
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        await Dispatcher(fixture).MaintainAsync(Database, default);
        InboxPublishResult again = await fixture.PublishAsync(Keyed("s-1"));
        await late.SaveChangesAsync();
        await DrainAsync(fixture);

        // What was published in between stays.
        Assert.Equal(
            again.NotificationId,
            Assert
                .Single(
                    (await fixture.Inbox.ListAsync(ada, Scope, null, 10)).Items
                )
                .Id
        );
    }

    // Two pages of people: the withdrawal commits while the second batch of
    // the first page is on its way to the outbox.
    private static async Task MailStopsAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        var cancelled = new ConcurrentBag<Guid>();
        fixture.Outbox.Cancel = id =>
        {
            cancelled.Add(id);
            return Task.FromResult(true);
        };
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 300).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] = "someone@example.com";
        }
        await fixture.PublishAsync(
            Keyed("s-1") with
            {
                Audience = InboxAudience.ForGroup("team"),
            }
        );
        fixture.Outbox.OnEnqueue = async _ =>
        {
            if (fixture.Outbox.Items.Count == 60)
            {
                fixture.Outbox.OnEnqueue = null;
                await SaveWithdrawalAsync(fixture);
            }
        };

        await DrainAsync(fixture);

        // The batch that was on its way ends, and no other starts.
        Assert.Equal(100, fixture.Outbox.Items.Count);
        Assert.Equal(100, cancelled.Distinct().Count());
        NotificationRecipientRecord[] recipients =
            await RowsAsync<NotificationRecipientRecord>(fixture);
        Assert.DoesNotContain(recipients, row =>
            row.State == NotificationRecipientState.Done
        );
        Assert.All(
            (await RowsAsync<NotificationDeliveryRecord>(fixture)).Where(row =>
                row.Channel == NotificationDeliveryChannel.Mail
            ),
            row =>
            {
                Assert.Equal(NotificationDeliveryState.Dropped, row.State);
                Assert.Null(row.Cursor);
            }
        );
    }

    private static async Task DigestAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        var cancelled = new ConcurrentBag<Guid>();
        fixture.Outbox.Cancel = id =>
        {
            cancelled.Add(id);
            return Task.FromResult(true);
        };
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Keyed("s-1", type: DigestType));
        await fixture.PublishAsync(Keyed("s-2", "order-7", DigestType));
        await DrainAsync(fixture);
        await SaveWithdrawalAsync(fixture);

        fixture.Clock.Advance(TimeSpan.FromDays(1));
        await DrainAsync(fixture);

        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(1, mail.Model.GetProperty("Count").GetInt32());

        // A digest that is in the outbox carries the others too, and stays.
        await using DbContext context = fixture.Open(0);
        await fixture.Writer.WithdrawAsync(Scope, App, "order-7", context);
        await context.SaveChangesAsync();
        await DrainAsync(fixture);
        Assert.Empty(cancelled);
    }

    // What this test alone counts: other tests run at the same time.
    private static MeterListener Listen(ConcurrentQueue<string> seen)
    {
        var flow = new AsyncLocal<bool> { Value = true };
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meter) =>
            {
                if (
                    instrument.Name
                    is "tasselli.notifications.withdrawn"
                        or "tasselli.notifications.mail.cancelled"
                        or "tasselli.notifications.push.skipped"
                )
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                if (flow.Value)
                {
                    string text = $"{instrument.Name} {value}";
                    foreach (KeyValuePair<string, object?> tag in tags)
                    {
                        text += $" {tag.Key}={tag.Value}";
                    }
                    seen.Enqueue(text);
                }
            }
        );
        listener.Start();
        return listener;
    }

    private static async Task PushAsync(bool server)
    {
        var seen = new ConcurrentQueue<string>();
        using MeterListener listener = Listen(seen);
        var phones = new Phones();
        await using NotificationStoreFixture fixture = await StartAsync(
            server,
            services =>
            {
                services.AddTasselliNotificationTypes(types =>
                    types.Add(PushType, type =>
                        type.Catalog(App, "closed.title", "closed.text")
                            .Allow(InboxChannel.InApp, InboxChannel.Push)
                    )
                );
                services.AddSingleton<IInboxPushDevices>(phones);
                services.AddSingleton<IInboxPushSender>(phones);
            }
        );
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        // One whose rows are written, and one before its fan-out.
        await fixture.PublishAsync(Keyed("s-1", type: PushType));
        await dispatcher.FanOutPushesAsync(Database, default);
        Assert.Equal(1, await fixture.CountAsync<NotificationPushRecord>());
        await fixture.PublishAsync(Keyed("s-2", type: PushType));
        await SaveWithdrawalAsync(fixture);

        await DrainAsync(fixture);
        while (await dispatcher.FanOutPushesAsync(Database, default)) { }
        while (await dispatcher.SendPushesAsync(Database, default)) { }

        Assert.Empty(phones.Sent);
        Assert.Contains(
            "tasselli.notifications.push.skipped 1 reason=withdrawn",
            seen
        );
        Assert.Equal(
            NotificationPushState.Skipped,
            Assert
                .Single(await RowsAsync<NotificationPushRecord>(fixture))
                .State
        );
    }

    private static async Task OutboxAsync(bool server)
    {
        await using NotificationStoreFixture fixture =
            await NotificationStoreFixture.CreateAsync(
                server,
                realOutbox: true,
                context: options => new KeyedContext(options)
            );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Keyed("s-1"));
        await fixture.PublishAsync(Keyed("s-2", "order-7"));
        await DrainAsync(fixture);
        Assert.All(await RowsAsync<MailOutboxRecord>(fixture), row =>
            Assert.Equal(MailOutboxState.Pending, row.State)
        );

        await SaveWithdrawalAsync(fixture);
        await DrainAsync(fixture);

        Assert.Equal(
            [MailOutboxState.Pending, MailOutboxState.Cancelled],
            (await RowsAsync<MailOutboxRecord>(fixture))
                .Select(row => row.State)
                .Order()
        );
    }

    // The person wrote one withdrawn notification, is mentioned in another
    // and removed a third one from the inbox.
    private static async Task ErasedAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        AuthenticationSubject subject = Subject(1);
        var team = new InboxGroup("team", fixture.Clock.Now);
        ClaimsPrincipal ada = fixture.Access.Reader(
            "ada",
            Scope,
            subject,
            null,
            team
        );
        ClaimsPrincipal bob = fixture.Access.Reader(
            "bob",
            Scope,
            Subject(2),
            null,
            team
        );
        InboxPublication group = Keyed("written") with
        {
            Audience = InboxAudience.ForGroup("team"),
        };
        await fixture.PublishAsync(group with { Actor = subject });
        await fixture.PublishAsync(
            group with
            {
                SourceKey = "mentions",
                Mentions = [subject],
            }
        );
        Guid kept = (
            await fixture.PublishAsync(
                group with
                {
                    SourceKey = "kept",
                    WithdrawalKey = "order-7",
                }
            )
        ).NotificationId;
        await fixture.Inbox.RemoveAsync(ada, Scope, kept);
        Assert.Equal(1, await fixture.CountAsync<NotificationReadRecord>());
        Assert.Equal(2, await SaveWithdrawalAsync(fixture));

        await EraseAsync(fixture, subject);
        await DrainAsync(fixture);

        Assert.Equal(0, await fixture.CountAsync<NotificationReadRecord>());
        Assert.All(await RowsAsync<NotificationRecord>(fixture), row =>
            Assert.Null(row.ActorKey)
        );
        Assert.Equal(
            kept,
            Assert
                .Single(
                    (await fixture.Inbox.ListAsync(bob, Scope, null, 10)).Items
                )
                .Id
        );
        Assert.Equal(0, await SaveWithdrawalAsync(fixture));
    }

    private static async Task EraseAsync(
        NotificationStoreFixture fixture,
        AuthenticationSubject subject
    ) =>
        Assert.All(
            await new EfNotificationErasure(
                fixture.Router,
                NullLogger<EfNotificationErasure>.Instance
            ).EraseAsync(
                new SubjectErasureScope(
                    Guid.NewGuid(),
                    subject.Authority,
                    subject.UserId.ToString("D"),
                    NotificationSubjects.Key(subject),
                    fixture.Clock.GetUtcNow()
                ),
                default
            ),
            report => Assert.Equal(SubjectErasureOutcome.Done, report.Outcome)
        );

    // The restore point is between the withdrawal and its delivery.
    private static async Task RecoveredAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Keyed("s-1"));
        await SaveWithdrawalAsync(fixture);

        RecoveryStepResult result = await fixture
            .Services.GetServices<IRecoveryStep>()
            .Single(step => step.Name == "tasselli.notifications")
            .RunAsync(
                new FakeRecoveryContext { Hold = fixture.Clock.Now },
                default
            );
        await DrainAsync(fixture);

        // The mail of the publication and the one that takes it back.
        Assert.Equal(2, result.Counts["dropped"]);
        Assert.Empty(fixture.Outbox.Items);
        Assert.Empty(
            (await fixture.Inbox.ListAsync(ada, Scope, null, 10)).Items
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        await Dispatcher(fixture).MaintainAsync(Database, default);
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>());
    }

    private static async Task PurgedAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await StartAsync(server);
        fixture.Outbox.Cancel = _ => Task.FromResult(true);
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Keyed("s-1"));
        await fixture.PublishAsync(Keyed("s-2", "order-7"));
        await DrainAsync(fixture);
        await SaveWithdrawalAsync(fixture);
        NotificationDispatcher dispatcher = Dispatcher(fixture);

        // Nobody delivered it yet, however long it takes.
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        await dispatcher.MaintainAsync(Database, default);
        Assert.Equal(2, await fixture.CountAsync<NotificationRecord>());

        fixture.Channel.Notices.Clear();
        await DrainAsync(fixture);
        // Dropped as too old, and the mail is taken back all the same.
        Assert.Empty(fixture.Channel.Notices);
        Assert.Single(
            await RowsAsync<NotificationRecipientRecord>(fixture),
            row => row.State == NotificationRecipientState.Skipped
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        await dispatcher.MaintainAsync(Database, default);

        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
        Assert.Equal(
            1,
            await fixture.CountAsync<NotificationRecipientRecord>()
        );
    }

    private static InboxPublication Keyed(
        string source,
        string key = Order,
        string type = TicketType
    ) => Publication(Scope, source, type: type) with { WithdrawalKey = key };

    private static Task<NotificationStoreFixture> StartAsync(
        bool server = false,
        Action<IServiceCollection>? extra = null
    ) =>
        NotificationStoreFixture.CreateAsync(
            server,
            context: options => new KeyedContext(options),
            extra: extra
        );

    private static Task<int> WithdrawAsync(
        NotificationStoreFixture fixture,
        DbContext context
    ) => fixture.Writer.WithdrawAsync(Scope, App, Order, context);

    private static async Task<int> SaveWithdrawalAsync(
        NotificationStoreFixture fixture
    )
    {
        // A withdrawal comes after what it withdraws.
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await using DbContext context = fixture.Open(0);
        int withdrawn = await WithdrawAsync(fixture, context);
        await context.SaveChangesAsync();
        return withdrawn;
    }

    private static NotificationDispatcher Dispatcher(
        NotificationStoreFixture fixture
    ) => fixture.Services.GetRequiredService<NotificationDispatcher>();

    private static async Task DrainAsync(NotificationStoreFixture fixture)
    {
        for (int round = 0; round < 1000; round++)
        {
            if (!await Dispatcher(fixture).PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    private static async Task<T[]> RowsAsync<T>(
        NotificationStoreFixture fixture
    )
        where T : class
    {
        await using DbContext context = fixture.Open(0);
        return await context.Set<T>().AsNoTracking().ToArrayAsync();
    }

    private static DbContextOptions Options(string provider)
    {
        var builder = new DbContextOptionsBuilder();
        _ = provider switch
        {
            "sqlite" => builder.UseSqlite("Data Source=:memory:"),
            "postgres" => builder.UseNpgsql("Host=postgres.invalid"),
            _ => builder.UseSqlServer("Server=sqlserver.invalid"),
        };
        return builder.Options;
    }

    private class PlainModel(DbContextOptions options) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotifications();
    }

    private sealed class KeyedModel(DbContextOptions options)
        : PlainModel(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliNotificationWithdrawal();
        }
    }

    private sealed class KeyedContext(
        DbContextOptions<TenantStoreContext> options
    ) : TenantStoreContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliNotificationWithdrawal();
            modelBuilder.ApplyTasselliNotificationPush();
        }
    }

    // One phone for each person.
    private sealed class Phones : IInboxPushDevices, IInboxPushSender
    {
        public ConcurrentQueue<InboxPush> Sent { get; } = [];

        public ValueTask<IReadOnlyList<InboxPushDevice>> FindAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<IReadOnlyList<InboxPushDevice>>([
                .. subjects.Select(subject => new InboxPushDevice(
                    subject,
                    "phone"
                )),
            ]);

        public ValueTask ForgetAsync(
            string scope,
            InboxPushDevice device,
            CancellationToken cancellationToken
        ) => ValueTask.CompletedTask;

        public Task<InboxPushResult> SendAsync(
            InboxPush push,
            CancellationToken cancellationToken
        )
        {
            Sent.Enqueue(push);
            return Task.FromResult(new InboxPushResult(InboxPushOutcome.Sent));
        }
    }
}
