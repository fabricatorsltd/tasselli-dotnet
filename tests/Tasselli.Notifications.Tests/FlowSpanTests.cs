using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The publish, realtime delivery and mail fan-out spans over the real store
// and dispatcher: each appears for the work it did, and none carries a
// recipient, address, scope, source key or text.
[Collection(FlowSpanCollection.Name)]
public sealed class FlowSpanTests
{
    [Fact]
    public async Task NotificationSpansCarryTypeAndCountsAndNoRecipient()
    {
        using var spans = new FlowSpans();
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 2).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        string[] addresses =
        [
            .. members.Select(member =>
                "a" + member.UserId.ToString("N")[..8] + "@example.com"
            ),
        ];
        for (int index = 0; index < members.Length; index++)
        {
            fixture.Directory.Addresses[members[index]] = addresses[index];
        }
        IInboxPublisher publisher =
            fixture.Services.GetRequiredService<IInboxPublisher>();
        InboxPublication publication = Publication(
            "a/1",
            "source-key-1",
            InboxAudience.ForGroup("team")
        );

        await publisher.PublishAndSaveAsync(publication);
        await publisher.PublishAndSaveAsync(publication);
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(new TenantDatabase(0), default))
            {
                break;
            }
        }
        int realtimeBefore = spans
            .Named("tasselli.notifications.realtime_delivery")
            .Length;
        await dispatcher.PassAsync(new TenantDatabase(0), default);

        spans.AssertSpans(
            "tasselli.notifications.publish",
            2,
            ("tasselli.notification.type", TicketType),
            ("tasselli.notification.duplicate", "False"),
            ("tasselli.notification.duplicate", "True"),
            ("tasselli.notification.trusted", "False")
        );
        Assert.NotEmpty(
            spans.Named("tasselli.notifications.realtime_delivery")
        );
        Assert.NotEmpty(spans.Named("tasselli.notifications.mail_fan_out"));
        // An idle pass leaves no delivery span behind.
        Assert.Equal(
            realtimeBefore,
            spans.Named("tasselli.notifications.realtime_delivery").Length
        );
        spans.AssertClean([
            .. addresses,
            "a/1",
            "source-key-1",
            "team",
            .. FlowSpans.Forms([.. members.Select(m => m.UserId)]),
        ]);
    }
}
