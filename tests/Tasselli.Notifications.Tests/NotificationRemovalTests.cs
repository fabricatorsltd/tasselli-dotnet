using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// A person removes a notification from their own inbox.
public sealed class NotificationRemovalTests
{
    private const string Scope = "a/1";
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public void The_mark_is_a_date_a_host_can_map_the_ticks_to() =>
        Assert.Equal(
            NotificationReadRecord.Removed,
            DateTimeOffset.MaxValue.UtcTicks
        );

    [Fact]
    public Task A_removed_notification_is_gone_for_that_person_only() =>
        RemovedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_removed_notification_is_gone_for_that_person_only_on_the_server() =>
        RemovedAsync(server: true);

    [Fact]
    public Task A_read_at_the_same_moment_does_not_bring_it_back() =>
        RacedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_read_at_the_same_moment_does_not_bring_it_back_on_the_server() =>
        RacedAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_mandatory_one_goes_only_after_it_was_read(bool all)
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        Guid id = (
            await fixture.PublishAsync(
                Publication(Scope, "s-1", type: MandatoryType)
            )
        ).NotificationId;

        Assert.Equal(
            NotificationErrors.Mandatory,
            await RefusedAsync(() => fixture.Inbox.RemoveAsync(ada, Scope, id))
        );
        Assert.Single((await ListAsync(fixture, ada)).Items);

        if (all)
        {
            await fixture.Inbox.ReadAllAsync(ada, Scope);
        }
        else
        {
            await fixture.Inbox.MarkReadAsync(ada, Scope, id);
        }
        await fixture.Inbox.RemoveAsync(ada, Scope, id);
        Assert.Empty((await ListAsync(fixture, ada)).Items);
    }

    [Fact]
    public async Task What_is_not_in_the_inbox_is_unknown()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        ClaimsPrincipal eve = fixture.Access.Reader("eve", Scope, Subject(2));
        Guid id = (
            await fixture.PublishAsync(Publication(Scope, "s-1"))
        ).NotificationId;
        // Mandatory, unread and of somebody else: nothing says it exists.
        Guid mandatory = (
            await fixture.PublishAsync(
                Publication(Scope, "s-2", type: MandatoryType)
            )
        ).NotificationId;

        foreach (Guid unknown in new[] { id, mandatory, Guid.NewGuid() })
        {
            Assert.Equal(
                NotificationErrors.NotFound,
                await RefusedAsync(() =>
                    fixture.Inbox.RemoveAsync(eve, Scope, unknown)
                )
            );
        }
        Assert.Equal(0, await fixture.CountAsync<NotificationReadRecord>());
        Assert.Equal(2, (await ListAsync(fixture, ada)).Items.Length);

        await fixture.Inbox.RemoveAsync(ada, Scope, id);
        Assert.Equal(
            NotificationErrors.NotFound,
            await RefusedAsync(() =>
                fixture.Inbox.MarkReadAsync(ada, Scope, id)
            )
        );
    }

    [Fact]
    public async Task A_removed_one_is_left_out_of_the_digest()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        Guid id = (
            await fixture.PublishAsync(
                Publication(Scope, "s-1", type: DigestType)
            )
        ).NotificationId;
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        while (await dispatcher.PassAsync(Database, default)) { }

        await fixture.Inbox.RemoveAsync(ada, Scope, id);
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        while (await dispatcher.PassAsync(Database, default)) { }

        Assert.Empty(fixture.Outbox.Items);
        await using DbContext context = fixture.Open(0);
        Assert.Equal(
            NotificationDigestState.Skipped,
            (await context.Set<NotificationDigestRecord>().SingleAsync()).State
        );
    }

    private static async Task RemovedAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        var joined = new InboxGroup("team", fixture.Clock.Now);
        ClaimsPrincipal ada = fixture.Access.Reader(
            "ada",
            Scope,
            Subject(1),
            null,
            joined
        );
        ClaimsPrincipal bob = fixture.Access.Reader(
            "bob",
            Scope,
            Subject(2),
            null,
            joined
        );
        InboxPublication team = Publication(
            Scope,
            "s-1",
            InboxAudience.ForGroup("team")
        );
        Guid id = (await fixture.PublishAsync(team)).NotificationId;
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        Guid other = (
            await fixture.PublishAsync(Publication(Scope, "s-2"))
        ).NotificationId;

        await fixture.Inbox.RemoveAsync(ada, Scope, id);
        // Again, as after a lost answer.
        await fixture.Inbox.RemoveAsync(ada, Scope, id);

        InboxPage page = await ListAsync(fixture, ada);
        Assert.Equal(other, Assert.Single(page.Items).Id);
        Assert.Equal(1, page.Unread);
        Assert.Equal(1, (await fixture.Inbox.UnreadAsync(ada, Scope)).Unread);
        InboxPage theirs = await ListAsync(fixture, bob);
        Assert.Equal(id, Assert.Single(theirs.Items).Id);
        Assert.False(theirs.Items[0].Read);

        // A replay of the publication stays a duplicate.
        Assert.True((await fixture.PublishAsync(team)).Duplicate);

        // The purge of the read rows that a watermark covers keeps the mark.
        await fixture.Inbox.MarkReadAsync(ada, Scope, other);
        await fixture.Inbox.ReadAllAsync(ada, Scope);
        await fixture
            .Services.GetRequiredService<NotificationDispatcher>()
            .MaintainAsync(Database, default);
        Assert.Equal(1, await fixture.CountAsync<NotificationReadRecord>());
        Assert.Equal(
            other,
            Assert.Single((await ListAsync(fixture, ada)).Items).Id
        );

        // It goes with the notification.
        fixture.Clock.Advance(TimeSpan.FromDays(91));
        await fixture
            .Services.GetRequiredService<NotificationDispatcher>()
            .MaintainAsync(Database, default);
        Assert.Equal(0, await fixture.CountAsync<NotificationReadRecord>());
    }

    private static async Task RacedAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        ClaimsPrincipal ada = fixture.Access.Reader("ada", Scope, Subject(1));
        Guid id = (
            await fixture.PublishAsync(Publication(Scope, "s-1"))
        ).NotificationId;
        // After the update that found no row, before the insert.
        fixture.Commands.AfterNonQuery = async _ =>
        {
            fixture.Commands.AfterNonQuery = null;
            await fixture.Inbox.MarkReadAsync(ada, Scope, id);
        };
        await fixture.Inbox.RemoveAsync(ada, Scope, id);
        Assert.Null(fixture.Commands.AfterNonQuery);
        Assert.Empty((await ListAsync(fixture, ada)).Items);

        // And the other way round.
        Guid second = (
            await fixture.PublishAsync(Publication(Scope, "s-2"))
        ).NotificationId;
        fixture.Commands.AfterReader = async _ =>
        {
            fixture.Commands.AfterReader = null;
            await fixture.Inbox.RemoveAsync(ada, Scope, second);
        };
        await fixture.Inbox.MarkReadAsync(ada, Scope, second);
        Assert.Empty((await ListAsync(fixture, ada)).Items);
    }

    private static Task<InboxPage> ListAsync(
        NotificationStoreFixture fixture,
        ClaimsPrincipal reader
    ) => fixture.Inbox.ListAsync(reader, Scope, null, 10);

    private static async Task<string> RefusedAsync(Func<Task> call) =>
        (await Assert.ThrowsAsync<NotificationException>(call)).Code;
}
