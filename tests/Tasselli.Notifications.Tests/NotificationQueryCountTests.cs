using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// Counts the commands of the fan-out and the inbox so a read that is not
// needed shows up as a failing number.
public sealed class NotificationQueryCountTests
{
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task AMandatoryTypeReadsNeitherPreferencesNorDigestSettings()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-1", type: MandatoryType)
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Single(fixture.Outbox.Items);
        Assert.Empty(Reads(fixture, "notification_preferences"));
        Assert.Empty(Reads(fixture, "notification_digest_settings"));
    }

    [Fact]
    public async Task DigestSettingsAreReadOnlyForARecipientWhoWantsADigest()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: MailType));
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Single(fixture.Outbox.Items);
        Assert.NotEmpty(Reads(fixture, "notification_preferences"));
        Assert.Empty(Reads(fixture, "notification_digest_settings"));
    }

    [Fact]
    public async Task ADigestRecipientStillReadsItsDigestSettings()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-1", type: DigestType)
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.NotEmpty(Reads(fixture, "notification_digest_settings"));
    }

    [Fact]
    public async Task ASingleSubjectFanOutCountsNoRecipientRows()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: MailType));
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Empty(Counts(fixture));
    }

    [Fact]
    public async Task AGroupPageCountsTheRowsOutsideThePageOnce()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 5).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "u" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                type: MailType
            )
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Equal(5, fixture.Outbox.Items.Count);
        Assert.Single(Counts(fixture));
    }

    [Fact]
    public async Task MarkReadChecksVisibilityAndTheReadRowInOneQuery()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        InboxPublishResult published = await fixture.PublishAsync(
            Publication("a/1", "s-1")
        );
        ClaimsPrincipal reader = fixture.Access.Reader("ada", "a/1", Subject(1));
        fixture.Commands.Recording = true;

        await fixture.Inbox.MarkReadAsync(reader, "a/1", published.NotificationId);

        Assert.Single(Reads(fixture, "notification_reads"));
        Assert.Equal(1, await fixture.CountAsync<NotificationReadRecord>(0));
    }

    [Fact]
    public void PaddedListsGrowToThePowerOfTwoByRepeatingTheLastItem()
    {
        Assert.Equal([1], EfNotificationInbox.Padded([1]));
        Assert.Equal([1, 2], EfNotificationInbox.Padded([1, 2]));
        Assert.Equal([1, 2, 3, 3], EfNotificationInbox.Padded([1, 2, 3]));
        Assert.Equal(
            [1, 2, 3, 4, 5, 5, 5, 5],
            EfNotificationInbox.Padded([1, 2, 3, 4, 5])
        );
        Assert.Empty(EfNotificationInbox.Padded<int>([]));
    }

    [Fact]
    public async Task DifferentRecipientCountsShareOneQueryShape()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        foreach (int count in new[] { 5, 6, 7, 8 })
        {
            string key = "g" + count;
            AuthenticationSubject[] members =
            [
                .. Enumerable.Range(1, count).Select(Subject),
            ];
            fixture.Access.Members[key] = members;
            foreach (AuthenticationSubject member in members)
            {
                fixture.Directory.Addresses[member] =
                    "u" + member.UserId.ToString("N")[..8] + "@example.com";
            }
        }
        fixture.Commands.Recording = true;
        foreach (int count in new[] { 5, 6, 7, 8 })
        {
            await fixture.PublishAsync(
                Publication(
                    "a/1",
                    "s-" + count,
                    InboxAudience.ForGroup("g" + count),
                    type: MailType
                )
            );
        }

        await DrainAsync(fixture);

        string[] shapes =
        [
            .. Reads(fixture, "notification_preferences")
                .Distinct(StringComparer.Ordinal),
        ];
        Assert.Single(shapes);
    }

    private static string[] Counts(NotificationStoreFixture fixture) =>
        [
            .. Reads(fixture, "notification_recipients")
                .Where(text => text.Contains("COUNT(", StringComparison.Ordinal)),
        ];

    private static string[] Reads(NotificationStoreFixture fixture, string table) =>
        [
            .. fixture
                .Commands.Executed.Select(command => command.Text)
                .Where(text =>
                    text.Contains(table, StringComparison.Ordinal)
                    && text.TrimStart().StartsWith("SELECT", StringComparison.Ordinal)
                ),
        ];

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
}
