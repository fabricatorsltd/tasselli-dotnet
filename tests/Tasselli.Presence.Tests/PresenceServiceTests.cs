using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;
using static Tasselli.Presence.Tests.PresenceHarness;

namespace Tasselli.Presence.Tests;

public sealed class PresenceServiceTests
{
    private static readonly PresenceResource Order = Resource();
    private static readonly string OrderKey = Key(Order);

    [Fact]
    public async Task AFirstBeatJoinsAndNotifiesItsGroup()
    {
        await using PresenceHarness presence = new();
        PresenceSnapshot first = await presence.BeatAsync(
            Caller(1),
            Order,
            Client(1)
        );

        Assert.Empty(first.Viewers);
        Assert.False(first.Truncated);
        Assert.Equal(TimeSpan.FromSeconds(20), first.BeatInterval);
        Assert.Equal(["shared"], presence.Notices.Groups(OrderKey));
        (string _, string _, Application.Notifications.RealtimeNotice notice) =
            Assert.Single(presence.Notices.Sent);
        Assert.Equal("presence.changed", notice.Type);
        Assert.Equal(
            presence.Clock.Now.ToUnixTimeMilliseconds(),
            notice.Revision
        );
        Assert.True(Guid.TryParse(notice.EventId, out _));

        PresenceSnapshot second = await presence.BeatAsync(
            Caller(2),
            Order,
            Client(2)
        );
        PresenceViewer anna = Assert.Single(second.Viewers);
        Assert.Equal(Subject(1), anna.Subject);
        Assert.Equal(PresenceState.Viewing, anna.State);
        Assert.False(anna.Self);
    }

    [Fact]
    public async Task ASteadyBeatRefreshesWithoutANotice()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Clear();

        presence.Clock.Now += TimeSpan.FromSeconds(20);
        await presence.BeatAsync(Caller(1), Order, Client(1));
        Assert.Empty(presence.Notices.Sent);

        // Refreshed: alive 60 seconds after the second beat, not the first.
        presence.Clock.Now += TimeSpan.FromSeconds(59);
        Assert.Single((await presence.ReadAsync(Caller(2), Order)).Viewers);
    }

    [Fact]
    public async Task AStateChangeIsWrittenAndNotified()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Clear();

        presence.Clock.Now += TimeSpan.FromSeconds(5);
        await presence.BeatAsync(
            Caller(1),
            Order,
            Client(1),
            PresenceState.Editing
        );

        Assert.Equal(["shared"], presence.Notices.Groups(OrderKey));
        Assert.Equal(
            PresenceState.Editing,
            Assert
                .Single((await presence.ReadAsync(Caller(2), Order)).Viewers)
                .State
        );
    }

    [Fact]
    public async Task AChangeInsideTheWriteIntervalWaitsForTheNextBeat()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Clear();

        presence.Clock.Now += TimeSpan.FromSeconds(4);
        await presence.BeatAsync(
            Caller(1),
            Order,
            Client(1),
            PresenceState.Editing
        );
        Assert.Empty(presence.Notices.Sent);
        Assert.Equal(
            PresenceState.Viewing,
            Assert
                .Single((await presence.ReadAsync(Caller(2), Order)).Viewers)
                .State
        );

        presence.Clock.Now += TimeSpan.FromSeconds(1);
        await presence.BeatAsync(
            Caller(1),
            Order,
            Client(1),
            PresenceState.Editing
        );
        Assert.Single(presence.Notices.Sent);
        Assert.Equal(
            PresenceState.Editing,
            Assert
                .Single((await presence.ReadAsync(Caller(2), Order)).Viewers)
                .State
        );
    }

    [Fact]
    public async Task EntriesExpireAtTheirLifetime()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        await presence.BeatAsync(
            Caller(3),
            Order,
            Client(3),
            PresenceState.Editing
        );

        presence.Clock.Now += TimeSpan.FromSeconds(60) - TimeSpan.FromTicks(1);
        Assert.Equal(
            2,
            (await presence.ReadAsync(Caller(2), Order)).Viewers.Length
        );
        presence.Clock.Now += TimeSpan.FromTicks(1);
        Assert.Equal(
            Subject(3),
            Assert
                .Single((await presence.ReadAsync(Caller(2), Order)).Viewers)
                .Subject
        );
        presence.Clock.Now += TimeSpan.FromMinutes(2);
        Assert.Empty((await presence.ReadAsync(Caller(2), Order)).Viewers);
    }

    [Fact]
    public async Task TheSweepNotifiesOncePerResourceAndGroup()
    {
        await using PresenceHarness presence = new();
        presence.Authorizer.Helpdesk();
        PresenceResource other = Resource("other");
        await presence.BeatAsync(Caller(1), Order, Client(1));
        await presence.BeatAsync(Caller(2), Order, Client(2));
        await presence.BeatAsync(Caller(10), Order, Client(10));
        await presence.BeatAsync(Caller(1), other, Client(1));
        await presence.BeatAsync(
            Caller(4),
            Order,
            Client(4),
            PresenceState.Editing
        );
        presence.Notices.Clear();

        presence.Clock.Now += TimeSpan.FromSeconds(60);
        Assert.Equal(3, await presence.SweepAsync());
        Assert.Equal(
            ["agent", "customer"],
            presence.Notices.Groups(OrderKey).Order(StringComparer.Ordinal)
        );
        Assert.Equal(["agent"], presence.Notices.Groups(Key(other)));
        presence.Notices.Clear();

        Assert.Equal(0, await presence.SweepAsync());
        Assert.Empty(presence.Notices.Sent);
        presence.Clock.Now += TimeSpan.FromMinutes(2);
        Assert.Equal(1, await presence.SweepAsync());
    }

    [Fact]
    public async Task ALeaveRemovesTheEntryOnceAndAnswersTheSameTwice()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Clear();

        await presence.LeaveAsync(Caller(1), Order, Client(1));
        await presence.LeaveAsync(Caller(1), Order, Client(1));
        await presence.LeaveAsync(
            Caller(1),
            Order with
            {
                ResourceId = "a b",
            },
            Client(1)
        );

        Assert.Single(presence.Notices.Sent);
        Assert.Empty((await presence.ReadAsync(Caller(2), Order)).Viewers);
        Assert.Equal(2, presence.Authorizer.Calls);
    }

    [Fact]
    public async Task AnImpersonationReadsAndNeverWrites()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        await presence.BeatAsync(Caller(1, session: 2), Order, Client(2));
        presence.Notices.Clear();

        PresenceSnapshot staff = await presence.BeatAsync(
            Caller(1, session: 9, impersonated: true),
            Order,
            Client(9)
        );
        Assert.Empty(presence.Notices.Sent);
        PresenceViewer customer = Assert.Single(staff.Viewers);
        Assert.False(customer.Self);
        Assert.Single(
            await presence.Store.ReadSubjectAsync(
                OrderKey,
                Subject(1),
                presence.Clock.Now
            ),
            entry => entry.SessionId == Caller(1).SessionId
        );
        Assert.Equal(
            2,
            (
                await presence.Store.ReadSubjectAsync(
                    OrderKey,
                    Subject(1),
                    presence.Clock.Now
                )
            ).Count
        );
    }

    [Fact]
    public async Task WithoutTheHubTheNoticeChannelSendsNothing()
    {
        ServiceCollection services = new();
        services.AddLogging();
        services.AddSingleton<IPresenceAuthorizer>(new ScriptedAuthorizer());
        Infrastructure.Presence.PresenceRegistration.AddTasselliPresence(
            services
        );
        Infrastructure.Presence.PresenceRegistration.AddTasselliPresenceMemoryStore(
            services
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.IsType<NoPresenceNoticeChannel>(
            provider.GetRequiredService<IPresenceNoticeChannel>()
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        PresenceSnapshot snapshot = await scope
            .ServiceProvider.GetRequiredService<IPresence>()
            .BeatAsync(Caller(1), Order, Client(1), PresenceState.Viewing);
        Assert.Empty(snapshot.Viewers);
    }

    [Fact]
    public async Task ARefusedBeatRemovesTheEntryAndNotifies()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Clear();
        presence.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Denied);

        PresenceException refused = await Assert.ThrowsAsync<PresenceException>(
            () =>
                presence.BeatAsync(Caller(1), Order, Client(1))
        );
        Assert.Equal(PresenceErrors.NotFound, refused.Code);
        Assert.Equal(["shared"], presence.Notices.Groups(OrderKey));
        Assert.Empty(
            await presence.Store.ReadSubjectAsync(
                OrderKey,
                Subject(1),
                presence.Clock.Now
            )
        );

        refused = await Assert.ThrowsAsync<PresenceException>(() =>
            presence.ReadAsync(Caller(1), Order)
        );
        Assert.Equal(PresenceErrors.NotFound, refused.Code);
    }

    [Fact]
    public async Task AFailingAuthorizerWritesNothingAndAnswersUnavailable()
    {
        await using PresenceHarness presence = new(options =>
            options.AuthorizerTimeout = TimeSpan.FromSeconds(1)
        );
        Func<
            AuthenticationSubject,
            PresenceResource,
            CancellationToken,
            ValueTask<PresenceAccess>
        >[] answers =
        [
            (_, _, _) => throw new InvalidOperationException("down"),
            async (_, _, _) =>
            {
                await Task.Delay(Timeout.Infinite, CancellationToken.None);
                return PresenceAccess.Shared;
            },
            async (_, _, token) =>
            {
                await Task.Delay(Timeout.Infinite, token);
                return PresenceAccess.Shared;
            },
            (_, _, _) =>
                ValueTask.FromResult(
                    new PresenceAccess(
                        true,
                        "Agents",
                        ImmutableHashSet<string>.Empty
                    )
                ),
            (_, _, _) => ValueTask.FromResult<PresenceAccess>(null!),
            (_, _, _) =>
                ValueTask.FromResult(
                    new PresenceAccess(
                        true,
                        "agent",
                        ImmutableHashSet.CreateRange(
                            Enumerable.Range(0, 17).Select(n => "g" + n)
                        )
                    )
                ),
        ];
        foreach (
            Func<
                AuthenticationSubject,
                PresenceResource,
                CancellationToken,
                ValueTask<PresenceAccess>
            > answer in answers
        )
        {
            presence.Authorizer.Answer = answer;
            PresenceException failed =
                await Assert.ThrowsAsync<PresenceException>(() =>
                    presence.BeatAsync(Caller(1), Order, Client(1))
                );
            Assert.Equal(PresenceErrors.Unavailable, failed.Code);
        }
        Assert.Empty(presence.Notices.Sent);
        Assert.Empty(
            await presence.Store.ReadSubjectAsync(
                OrderKey,
                Subject(1),
                presence.Clock.Now
            )
        );
    }

    [Fact]
    public async Task MalformedInputIsRefusedBeforeTheAuthorizer()
    {
        await using PresenceHarness presence = new();
        Assert.Equal(
            PresenceErrors.NotFound,
            (
                await Assert.ThrowsAsync<PresenceException>(() =>
                    presence.BeatAsync(
                        Caller(1),
                        Order with
                        {
                            ResourceType = "Order",
                        },
                        Client(1)
                    )
                )
            ).Code
        );
        Assert.Equal(
            PresenceErrors.InvalidInput,
            (
                await Assert.ThrowsAsync<PresenceException>(() =>
                    presence.BeatAsync(Caller(1), Order, "short")
                )
            ).Code
        );
        Assert.Equal(
            PresenceErrors.InvalidInput,
            (
                await Assert.ThrowsAsync<PresenceException>(() =>
                    presence.BeatAsync(
                        Caller(1),
                        Order,
                        Client(1),
                        (PresenceState)5
                    )
                )
            ).Code
        );
        Assert.Equal(
            PresenceErrors.InvalidInput,
            (
                await Assert.ThrowsAsync<PresenceException>(() =>
                    presence.ReadAsync(Caller(1), Order, "bad id")
                )
            ).Code
        );
        Assert.Equal(
            PresenceErrors.InvalidInput,
            (
                await Assert.ThrowsAsync<PresenceException>(() =>
                    presence.LeaveAsync(Caller(1), Order, "bad id")
                )
            ).Code
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            presence.BeatAsync(
                new PresenceCaller(Subject(1), Guid.Empty),
                Order,
                Client(1)
            )
        );
        Assert.Equal(0, presence.Authorizer.Calls);
    }

    [Fact]
    public async Task TenantsCompaniesAndAppsNeverMeet()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        foreach (
            PresenceResource other in (PresenceResource[])
                [
                    Order with
                    {
                        Tenant = "t-43",
                    },
                    Order with
                    {
                        Company = "c-8",
                    },
                    Order with
                    {
                        App = "erp",
                    },
                    Order with
                    {
                        ResourceType = "invoice",
                    },
                ]
        )
        {
            Assert.Empty((await presence.ReadAsync(Caller(2), other)).Viewers);
        }
    }

    [Fact]
    public async Task AnotherSessionsEntryIsOutOfReach()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Clear();

        // Same client id, another session of another subject: a new entry,
        // and a leave that removes nothing of the first.
        await presence.LeaveAsync(Caller(2), Order, Client(1));
        Assert.Empty(presence.Notices.Sent);
        await presence.BeatAsync(Caller(2), Order, Client(1));
        PresenceSnapshot read = await presence.ReadAsync(Caller(3), Order);
        Assert.Equal(2, read.Viewers.Length);
    }

    [Fact]
    public async Task TheResourceCapRefusesOneMoreAndIgnoresExpiredEntries()
    {
        await using PresenceHarness presence = new();
        for (int index = 0; index < 20; index++)
        {
            await presence.BeatAsync(
                Caller(1),
                Resource("r" + index),
                Client(1)
            );
        }
        PresenceException refused = await Assert.ThrowsAsync<PresenceException>(
            () =>
                presence.BeatAsync(Caller(1), Resource("r20"), Client(1))
        );
        Assert.Equal(PresenceErrors.TooManyResources, refused.Code);

        // Another session of the same subject has its own cap.
        await presence.BeatAsync(
            Caller(1, session: 2),
            Resource("r20"),
            Client(1)
        );

        presence.Clock.Now += TimeSpan.FromSeconds(60);
        await presence.BeatAsync(Caller(1), Resource("r20"), Client(1));
    }

    [Fact]
    public async Task ACustomerNeverSeesNorHearsAnAgent()
    {
        await using PresenceHarness presence = new();
        presence.Authorizer.Helpdesk();
        await presence.BeatAsync(
            Caller(10),
            Order,
            Client(10),
            PresenceState.Editing
        );
        presence.Notices.Clear();

        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Clock.Now += TimeSpan.FromSeconds(5);
        await presence.BeatAsync(
            Caller(1),
            Order,
            Client(1),
            PresenceState.Editing
        );
        await presence.LeaveAsync(Caller(1), Order, Client(1));
        await presence.BeatAsync(Caller(2), Order, Client(2));
        await presence.EndAsync(
            new SessionEnd(
                Subject(2),
                Caller(2).SessionId,
                null,
                presence.Clock.Now,
                SessionEndReasons.Logout
            )
        );
        await presence.BeatAsync(Caller(3), Order, Client(3));
        presence.Clock.Now += TimeSpan.FromSeconds(60);
        await presence.SweepAsync();

        Assert.DoesNotContain("customer", presence.Notices.Groups(OrderKey));
        Assert.Equal(7, presence.Notices.Groups(OrderKey).Length);

        presence.Clock.Now -= TimeSpan.FromSeconds(60);
        await presence.BeatAsync(Caller(4), Order, Client(4));
        PresenceSnapshot customer = await presence.ReadAsync(
            Caller(10),
            Order,
            Client(10)
        );
        Assert.Empty(customer.Viewers);
        Assert.False(customer.Truncated);

        PresenceSnapshot agent = await presence.ReadAsync(Caller(5), Order);
        Assert.Equal(
            [Subject(4), Subject(10)],
            agent.Viewers.Select(viewer => viewer.Subject)
        );
        Assert.Equal(PresenceState.Editing, agent.Viewers[1].State);
    }

    [Fact]
    public async Task AGroupChangeMovesEveryTabAndNotifiesBothGroups()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1), Order, Client(1));
        await presence.BeatAsync(Caller(1), Order, Client(2));
        presence.Notices.Clear();

        presence.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(ScriptedAuthorizer.Agent);
        presence.Clock.Now += TimeSpan.FromSeconds(1);
        await presence.BeatAsync(Caller(1), Order, Client(1));

        Assert.Equal(
            ["agent", "shared"],
            presence.Notices.Groups(OrderKey).Order(StringComparer.Ordinal)
        );
        Assert.All(
            await presence.Store.ReadSubjectAsync(
                OrderKey,
                Subject(1),
                presence.Clock.Now
            ),
            entry => Assert.Equal("agent", entry.Group)
        );
    }

    [Fact]
    public async Task OwnEntriesInAHiddenGroupStaySelfOutsideImpersonation()
    {
        await using PresenceHarness presence = new();
        presence.Authorizer.Helpdesk();
        await presence.BeatAsync(
            Caller(10),
            Order,
            Client(1),
            PresenceState.Editing
        );
        await presence.BeatAsync(Caller(10, session: 2), Order, Client(2));

        PresenceSnapshot tab = await presence.ReadAsync(
            Caller(10, session: 2),
            Order,
            Client(2)
        );
        PresenceViewer self = Assert.Single(tab.Viewers);
        Assert.True(self.Self);
        Assert.Equal(PresenceState.Editing, self.State);

        // Without a client id every entry counts, still one viewer.
        Assert.True(
            Assert
                .Single((await presence.ReadAsync(Caller(10), Order)).Viewers)
                .Self
        );

        // The calling client alone is not listed.
        await presence.LeaveAsync(Caller(10), Order, Client(1));
        Assert.Empty(
            (
                await presence.ReadAsync(
                    Caller(10, session: 2),
                    Order,
                    Client(2)
                )
            ).Viewers
        );

        Assert.Empty(
            (
                await presence.ReadAsync(
                    Caller(10, session: 3, impersonated: true),
                    Order
                )
            ).Viewers
        );
    }

    [Fact]
    public async Task HiddenRowsNeverTruncate()
    {
        await using PresenceHarness presence = new(options =>
        {
            options.MaximumViewers = 2;
            options.MaximumResourcesPerSession = 200;
        });
        presence.Authorizer.Helpdesk();
        for (int user = 1; user < 10; user++)
        {
            await presence.BeatAsync(Caller(user), Order, Client(user));
        }
        await presence.BeatAsync(Caller(10), Order, Client(10));
        await presence.BeatAsync(Caller(11), Order, Client(11));
        PresenceSnapshot customer = await presence.ReadAsync(Caller(12), Order);
        Assert.Empty(customer.Viewers);
        Assert.False(customer.Truncated);

        PresenceSnapshot agent = await presence.ReadAsync(
            Caller(12, session: 2, impersonated: true),
            Order
        );
        Assert.Empty(agent.Viewers);

        presence.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(ScriptedAuthorizer.Agent);
        PresenceSnapshot all = await presence.ReadAsync(Caller(1), Order);
        Assert.Equal(2, all.Viewers.Length);
        Assert.True(all.Truncated);
    }

    [Fact]
    public async Task ManyTabsOfOneSubjectAreOneViewer()
    {
        await using PresenceHarness presence = new(options =>
            options.MaximumViewers = 2
        );
        for (int tab = 0; tab < 8; tab++)
        {
            await presence.BeatAsync(
                Caller(1, session: tab + 1),
                Order,
                Client(tab)
            );
        }
        PresenceSnapshot read = await presence.ReadAsync(Caller(2), Order);
        Assert.Single(read.Viewers);
        Assert.False(read.Truncated);

        // More tabs than the rows of a read: everyone is still listed.
        await presence.BeatAsync(Caller(1, session: 9), Order, Client(9));
        await presence.BeatAsync(Caller(3), Order, Client(10));
        read = await presence.ReadAsync(Caller(2), Order);
        Assert.Equal(2, read.Viewers.Length);
        Assert.False(read.Truncated);
    }

    [Fact]
    public async Task SessionEndsRemoveTheirEntries()
    {
        await using PresenceHarness presence = new();
        await presence.BeatAsync(Caller(1, session: 1), Order, Client(1));
        await presence.BeatAsync(Caller(1, session: 2), Order, Client(2));
        await presence.BeatAsync(Caller(1, session: 3), Order, Client(3));
        await presence.BeatAsync(Caller(2), Order, Client(4));
        presence.Notices.Clear();
        DateTimeOffset at = presence.Clock.Now;

        await presence.EndAsync(
            new(
                Subject(1),
                Caller(1, session: 1).SessionId,
                null,
                at,
                SessionEndReasons.Logout
            )
        );
        Assert.Equal(["shared"], presence.Notices.Groups(OrderKey));
        Assert.Equal(
            2,
            (
                await presence.Store.ReadSubjectAsync(OrderKey, Subject(1), at)
            ).Count
        );

        await presence.EndAsync(
            new(
                Subject(1),
                null,
                Caller(1, session: 3).SessionId,
                at,
                SessionEndReasons.RevokedOthers
            )
        );
        IReadOnlyList<PresenceEntry> kept =
            await presence.Store.ReadSubjectAsync(OrderKey, Subject(1), at);
        Assert.Equal(
            Caller(1, session: 3).SessionId,
            Assert.Single(kept).SessionId
        );

        await presence.EndAsync(
            new(Subject(1), null, null, at, SessionEndReasons.Erased)
        );
        Assert.Empty(
            await presence.Store.ReadSubjectAsync(OrderKey, Subject(1), at)
        );
        Assert.Single(
            await presence.Store.ReadSubjectAsync(OrderKey, Subject(2), at)
        );

        presence.Notices.Clear();
        await presence.EndAsync(
            new(Subject(1), null, null, at, SessionEndReasons.Erased)
        );
        Assert.Empty(presence.Notices.Sent);
    }

    [Fact]
    public async Task AFailingOrSlowChannelNeverFailsABeat()
    {
        await using PresenceHarness presence = new(options =>
            options.NoticeTimeout = TimeSpan.FromMilliseconds(100)
        );
        presence.Notices.Fault = () =>
            throw new InvalidOperationException("hub down");
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Notices.Fault = () => Task.Delay(Timeout.Infinite);
        await presence.BeatAsync(Caller(2), Order, Client(2));
        Assert.Equal(
            2,
            presence.Logs.Entries.Count(entry =>
                entry.Level == LogLevel.Warning
            )
        );
    }

    [Fact]
    public async Task LogsNameNoResourceSubjectSessionOrClient()
    {
        await using PresenceHarness presence = new(options =>
            options.NoticeTimeout = TimeSpan.FromMilliseconds(100)
        );
        presence.Notices.Fault = () =>
            throw new InvalidOperationException(OrderKey);
        await presence.BeatAsync(Caller(1), Order, Client(1));
        presence.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("8812");
        await Assert.ThrowsAsync<PresenceException>(() =>
            presence.BeatAsync(Caller(1), Order, Client(1))
        );
        presence.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult<PresenceAccess>(null!);
        await Assert.ThrowsAsync<PresenceException>(() =>
            presence.BeatAsync(Caller(1), Order, Client(1))
        );

        string[] forbidden =
        [
            OrderKey,
            "8812",
            "t-42",
            Authority,
            Subject(1).UserId.ToString(),
            Caller(1).SessionId.ToString(),
            Caller(1).SessionId.ToString("N"),
            Client(1),
        ];
        Assert.NotEmpty(presence.Logs.Entries);
        foreach ((LogLevel _, string message) in presence.Logs.Entries)
        {
            foreach (string value in forbidden)
            {
                Assert.DoesNotContain(
                    value,
                    message,
                    StringComparison.OrdinalIgnoreCase
                );
            }
        }
    }

    [Fact]
    public async Task StartFailsWithoutAStoreOrAnAuthorizer()
    {
        foreach (bool store in new[] { false, true })
        {
            ServiceCollection services = new();
            services.AddLogging();
            Infrastructure.Presence.PresenceRegistration.AddTasselliPresence(
                services
            );
            if (store)
            {
                Infrastructure.Presence.PresenceRegistration.AddTasselliPresenceMemoryStore(
                    services
                );
            }
            await using ServiceProvider provider =
                services.BuildServiceProvider();
            IHostedLifecycleService check = provider
                .GetServices<IHostedService>()
                .OfType<IHostedLifecycleService>()
                .Single();
            InvalidOperationException failed =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    check.StartingAsync(default)
                );
            Assert.Contains(
                store ? "IPresenceAuthorizer" : "IPresenceStore",
                failed.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task TheSessionEndChannelIsACleanupChannel()
    {
        await using PresenceHarness presence = new();
        Assert.Single(
            presence.Services.GetServices<ISessionEndChannel>(),
            channel => channel is ISessionEndCleanup
        );
    }
}
