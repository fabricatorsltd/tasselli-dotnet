using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Presence;
using Tasselli.Presence.AspNetCore;
using static Tasselli.Presence.Tests.PresenceHarness;

namespace Tasselli.Presence.Tests;

public sealed class PresenceHubTests
{
    private const string Order = PresenceHost.Prefix + "/order/8812";

    [Fact]
    public async Task AWatcherHearsEveryChangeOfItsResource()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        using HttpClient marco = host.Client(PresenceHost.Caller(2));

        await BeatAsync(marco, Client(2), "viewing");
        JsonElement notice = await anna.NextAsync();
        Assert.Equal(
            "presence.changed",
            notice.GetProperty("type").GetString()
        );
        Assert.True(
            Guid.TryParse(notice.GetProperty("eventId").GetString(), out _)
        );
        Assert.Equal(
            host.Clock.Now.ToUnixTimeMilliseconds(),
            notice.GetProperty("revision").GetInt64()
        );
        Assert.Equal(3, notice.EnumerateObject().Count());

        await BeatAsync(
            marco,
            Client(2),
            "viewing",
            PresenceHost.Prefix + "/order/8813"
        );
        await marco.PostAsJsonAsync(
            Order + "/leave",
            new { clientId = Client(2) }
        );
        await anna.NextAsync();
        Assert.False(anna.HasMore);

        host.Clock.Now += TimeSpan.FromSeconds(3);
        await anna.Connection.InvokeAsync("Unwatch");
        await BeatAsync(marco, Client(2), "viewing");
        await Task.Delay(200);
        Assert.False(anna.HasMore);
    }

    [Fact]
    public async Task ACustomerWatcherNeverHearsAnAgent()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        host.Authorizer.Helpdesk();
        await using Watcher customer = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(10)
        );
        await using Watcher agent = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(5)
        );
        await customer.Connection.InvokeAsync("Watch", "order", "8812");
        await agent.Connection.InvokeAsync("Watch", "order", "8812");

        using HttpClient marco = host.Client(PresenceHost.Caller(2));
        await BeatAsync(marco, Client(2), "viewing");
        await agent.NextAsync();
        using HttpClient requester = host.Client(PresenceHost.Caller(11));
        await BeatAsync(requester, Client(11), "editing");
        await agent.NextAsync();
        await Task.Delay(200);
        Assert.False(customer.HasMore);
    }

    [Fact]
    public async Task ARefusedOrMalformedWatchIsDenied()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Denied);
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await AssertRefusedAsync(anna, PresenceErrors.Denied, "order", "8812");
        host.Clock.Now += TimeSpan.FromSeconds(2);
        await AssertRefusedAsync(anna, PresenceErrors.Denied, "Order", "8812");
        host.Clock.Now += TimeSpan.FromSeconds(2);
        await AssertRefusedAsync(anna, PresenceErrors.Denied, "order", "88 12");

        await using Watcher unscoped = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1),
            "none"
        );
        await AssertRefusedAsync(
            unscoped,
            PresenceErrors.Denied,
            "order",
            "8812"
        );
        await using Watcher failing = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1),
            "fail"
        );
        await AssertRefusedAsync(
            failing,
            PresenceErrors.Unavailable,
            "order",
            "8812"
        );
    }

    [Fact]
    public async Task ASecondWatchWithinTwoSecondsIsUnavailableAndLeavesTheGroups()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        await AssertRefusedAsync(
            anna,
            PresenceErrors.Unavailable,
            "order",
            "8812"
        );

        using HttpClient marco = host.Client(PresenceHost.Caller(2));
        await BeatAsync(marco, Client(2), "viewing");
        await Task.Delay(200);
        Assert.False(anna.HasMore);

        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        host.Clock.Now += TimeSpan.FromSeconds(2);
        await AssertRefusedAsync(
            anna,
            PresenceErrors.Unavailable,
            "order",
            "8812"
        );
    }

    [Fact]
    public async Task ASessionWatchesOnAtMostMaximumResourcesConnections()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<PresenceOptions>(options =>
                    options.MaximumResourcesPerSession = 2
                )
        );
        var scope = (PresenceHost.HeaderScope)
            host.App.Services.GetRequiredService<IPresenceScopeSource>();
        await using Watcher first = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await using Watcher second = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await using Watcher third = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await first.Connection.InvokeAsync("Watch", "order", "8812");
        await second.Connection.InvokeAsync("Watch", "order", "8812");
        int authorized = host.Authorizer.Calls;
        int scoped = scope.Calls;

        await AssertRefusedAsync(
            third,
            PresenceErrors.Unavailable,
            "order",
            "8812"
        );
        Assert.Equal(authorized, host.Authorizer.Calls);
        Assert.Equal(scoped, scope.Calls);
        // Another session of the same user is not counted.
        await using Watcher other = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1, 2)
        );
        await other.Connection.InvokeAsync("Watch", "order", "8812");

        // A re-watch at the cap, an unwatch and a disconnect free their count.
        host.Clock.Now += TimeSpan.FromSeconds(2);
        await second.Connection.InvokeAsync("Watch", "order", "8813");
        await second.Connection.InvokeAsync("Unwatch");
        await third.Connection.InvokeAsync("Watch", "order", "8812");
        await first.DisposeAsync();
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        for (int wait = 0; watches.Count > 2 && wait < 50; wait++)
        {
            await Task.Delay(100);
        }
        host.Clock.Now += TimeSpan.FromSeconds(2);
        await second.Connection.InvokeAsync("Watch", "order", "8812");
    }

    [Fact]
    public async Task ARefusedWatchAtTheCapFreesItsCount()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<PresenceOptions>(options =>
                    options.MaximumResourcesPerSession = 2
                )
        );
        await using Watcher first = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await using Watcher second = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await using Watcher third = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await using Watcher fourth = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await first.Connection.InvokeAsync("Watch", "order", "8812");
        await second.Connection.InvokeAsync("Watch", "order", "8812");

        host.Clock.Now += TimeSpan.FromSeconds(2);
        await AssertRefusedAsync(
            second,
            PresenceErrors.Denied,
            "order",
            "88 12"
        );
        await third.Connection.InvokeAsync("Watch", "order", "8812");
        await AssertRefusedAsync(
            third,
            PresenceErrors.Unavailable,
            "order",
            "8812"
        );
        await fourth.Connection.InvokeAsync("Watch", "order", "8812");
    }

    [Fact]
    public async Task AWatchDroppedByTheCheckFreesItsCount()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<PresenceOptions>(options =>
                    options.MaximumResourcesPerSession = 1
                )
        );
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        await CheckAsync(host);
        await CheckAsync(host);
        await CheckAsync(host);
        await anna.DeniedAsync();
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        Assert.Equal(0, watches.Count);

        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Shared);
        await using Watcher again = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await again.Connection.InvokeAsync("Watch", "order", "8812");
    }

    [Fact]
    public async Task AnOlderWatchOfAConnectionNeverReleasesTheNewerClaim()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<PresenceOptions>(options =>
                    options.MaximumResourcesPerSession = 1
                )
        );
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        var session = Guid.NewGuid();
        long older = Assert.NotNull(watches.Claim("c-1", session));
        long newer = Assert.NotNull(watches.Claim("c-1", session));

        watches.Release("c-1", older);
        Assert.Null(watches.Claim("c-2", session));
        watches.Release("c-1", newer);
        Assert.NotNull(watches.Claim("c-2", session));
    }

    [Fact]
    public async Task AJoinThatFailsLeavesNoWatch()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        FailingGroups groups = new();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            watches.WatchAsync(
                "c-1",
                Subject(1),
                new PresenceResource("t-42", "c-7", "crm", "order", "8812"),
                groups,
                default
            )
        );
        Assert.Equal(0, watches.Count);
        Assert.Single(groups.Removed);
    }

    [Fact]
    public async Task TheCheckDropsAWatchTheAuthorizerNowRefuses()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");

        // A failure keeps the watch.
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        await CheckAsync(host);
        using HttpClient marco = host.Client(PresenceHost.Caller(2));
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Shared);
        await BeatAsync(marco, Client(2), "viewing");
        await anna.NextAsync();

        host.Authorizer.Answer = (subject, _, _) =>
            ValueTask.FromResult(
                subject == Subject(1)
                    ? PresenceAccess.Denied
                    : PresenceAccess.Shared
            );
        await CheckAsync(host);
        await anna.DeniedAsync();
        host.Clock.Now += TimeSpan.FromSeconds(5);
        await BeatAsync(marco, Client(2), "editing");
        await Task.Delay(200);
        Assert.False(anna.HasMore);
    }

    [Fact]
    public async Task TheCheckDropsAWatchAfterThreeFailuresInARow()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");

        // A good answer resets the count.
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        await CheckAsync(host);
        await CheckAsync(host);
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Shared);
        await CheckAsync(host);
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        await CheckAsync(host);
        await CheckAsync(host);
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        Assert.Equal(1, watches.Count);

        await CheckAsync(host);
        Assert.Equal(0, watches.Count);
        await anna.DeniedAsync();
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Shared);
        using HttpClient marco = host.Client(PresenceHost.Caller(2));
        await BeatAsync(marco, Client(2), "viewing");
        await Task.Delay(200);
        Assert.False(anna.HasMore);
    }

    [Fact]
    public async Task ADroppedWatchThatFailsToLeaveIsReleasedAndDenied()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<PresenceOptions>(options =>
                    options.MaximumResourcesPerSession = 1
                )
        );
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Denied);

        await CheckAsync(host, new FailingGroups { RemoveFails = true });
        await anna.DeniedAsync();
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Shared);
        await using Watcher again = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await again.Connection.InvokeAsync("Watch", "order", "8812");
    }

    [Fact]
    public async Task AValidAnswerResetsTheFailuresWhenAJoinFails()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        await CheckAsync(host);
        await CheckAsync(host);

        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(ScriptedAuthorizer.Agent);
        await CheckAsync(host, new FailingGroups());
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        await CheckAsync(host);
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        Assert.Equal(1, watches.Count);
    }

    // A check that finds the same groups makes no group call, and still ends a
    // row of failures.
    [Fact]
    public async Task ACheckWithTheSameGroupsCallsNoGroupAndResetsTheFailures()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        PresenceWatches watches =
            host.App.Services.GetRequiredService<PresenceWatches>();
        var groups = new FailingGroups();
        for (int round = 0; round < 3; round++)
        {
            host.Authorizer.Answer = (_, _, _) =>
                ValueTask.FromResult(PresenceAccess.Shared);
            await CheckAsync(host, groups);
            await CheckAsync(host, groups);
            host.Authorizer.Answer = (_, _, _) =>
                throw new InvalidOperationException("down");
            await CheckAsync(host, groups);
            await CheckAsync(host, groups);
            Assert.Equal(1, watches.Count);
        }
        Assert.Empty(groups.Removed);
        await CheckAsync(host, groups);
        Assert.Equal(0, watches.Count);
        await anna.DeniedAsync();
    }

    [Fact]
    public async Task TheCheckFollowsTheVisibleGroups()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        host.Authorizer.Helpdesk();
        await using Watcher watcher = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(5)
        );
        await watcher.Connection.InvokeAsync("Watch", "order", "8812");
        using HttpClient requester = host.Client(PresenceHost.Caller(11));

        // The watcher becomes a customer: it leaves the customer group it
        // saw as an agent.
        host.Authorizer.Answer = (subject, _, _) =>
            ValueTask.FromResult(
                subject == Subject(5)
                    ? ScriptedAuthorizer.Customer
                    : ScriptedAuthorizer.Customer
            );
        await CheckAsync(host);
        await BeatAsync(requester, Client(11), "viewing");
        await Task.Delay(200);
        Assert.False(watcher.HasMore);

        host.Authorizer.Helpdesk();
        await CheckAsync(host);
        host.Clock.Now += TimeSpan.FromSeconds(5);
        await BeatAsync(requester, Client(11), "editing");
        await watcher.NextAsync();
    }

    [Fact]
    public async Task ARewatchSurvivesAStaleRefusal()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");

        TaskCompletionSource<PresenceAccess> stale = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        TaskCompletionSource asked = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        host.Authorizer.Answer = (_, _, _) =>
        {
            asked.TrySetResult();
            return new ValueTask<PresenceAccess>(stale.Task);
        };
        Task check = CheckAsync(host);
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(5));

        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Shared);
        host.Clock.Now += TimeSpan.FromSeconds(2);
        await anna.Connection.InvokeAsync("Watch", "order", "8813");
        stale.SetResult(PresenceAccess.Denied);
        await check;

        using HttpClient marco = host.Client(PresenceHost.Caller(2));
        await BeatAsync(
            marco,
            Client(2),
            "viewing",
            PresenceHost.Prefix + "/order/8813"
        );
        await anna.NextAsync();
        Assert.False(anna.WasDenied);
    }

    [Fact]
    public async Task AScopedAuthorizerServesWatchesAndTheCheck()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
            {
                services.RemoveAll<IPresenceAuthorizer>();
                services.AddScoped<IPresenceAuthorizer>(provider =>
                    provider.GetRequiredService<ScriptedAuthorizer>()
                );
            }
        );
        await using Watcher anna = await Watcher.StartAsync(
            host,
            PresenceHost.Caller(1)
        );
        await anna.Connection.InvokeAsync("Watch", "order", "8812");
        host.Authorizer.Answer = (_, _, _) =>
            ValueTask.FromResult(PresenceAccess.Denied);
        await CheckAsync(host);
        await anna.DeniedAsync();
    }

    [Fact]
    public async Task TheHubChannelWinsInBothOrdersAndAHostChannelIsKept()
    {
        foreach (bool hubFirst in new[] { false, true })
        {
            await using PresenceHost host = await PresenceHost.StartAsync(
                hubFirst: hubFirst
            );
            Assert.Equal(
                "HubPresenceNoticeChannel",
                host.App.Services.GetRequiredService<IPresenceNoticeChannel>()
                    .GetType()
                    .Name
            );
            Assert.Single(
                host.App.Services.GetServices<IPresenceNoticeChannel>()
            );
        }
        foreach (bool between in new[] { false, true })
        {
            RecordingChannel own = new();
            ServiceCollection services = [];
            if (!between)
            {
                services.AddSingleton<IPresenceNoticeChannel>(own);
                services.AddTasselliPresenceHub();
                Infrastructure.Presence.PresenceRegistration.AddTasselliPresence(
                    services
                );
            }
            else
            {
                Infrastructure.Presence.PresenceRegistration.AddTasselliPresence(
                    services
                );
                services.AddSingleton<IPresenceNoticeChannel>(own);
                services.AddTasselliPresenceHub();
            }
            Assert.Same(
                own,
                Assert
                    .Single(services, descriptor =>
                        descriptor.ServiceType == typeof(IPresenceNoticeChannel)
                    )
                    .ImplementationInstance
            );
        }
    }

    [Fact]
    public async Task TheWatchCheckFollowsTheRealtimeInterval()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<Realtime.SignalR.TasselliRealtimeOptions>(
                    options => options.ReauthenticationInterval = null
                )
        );
        Assert.Equal(TimeSpan.FromSeconds(60), WatchCheck(host).Interval);
        await using PresenceHost configured = await PresenceHost.StartAsync(
            services =>
                services.Configure<Realtime.SignalR.TasselliRealtimeOptions>(
                    options =>
                        options.ReauthenticationInterval = TimeSpan.FromSeconds(
                            30
                        )
                )
        );
        Assert.Equal(TimeSpan.FromSeconds(30), WatchCheck(configured).Interval);
    }

    private static PresenceWatchCheck WatchCheck(PresenceHost host) =>
        host
            .App.Services.GetServices<IHostedService>()
            .OfType<PresenceWatchCheck>()
            .Single();

    private static Task CheckAsync(PresenceHost host) =>
        WatchCheck(host).CheckOnceAsync(default);

    // A check whose hub group calls go to groups.
    private static Task CheckAsync(PresenceHost host, IGroupManager groups) =>
        host
            .App.Services.GetRequiredService<PresenceWatches>()
            .CheckAsync(
                new FailingHub(
                    host.App.Services.GetRequiredService<
                        IHubContext<TasselliPresenceHub>
                    >(),
                    groups
                ),
                TimeSpan.Zero,
                default
            );

    private static Task<HttpResponseMessage> BeatAsync(
        HttpClient client,
        string clientId,
        string state,
        string path = Order
    ) => client.PostAsJsonAsync(path + "/beat", new { clientId, state });

    private static async Task AssertRefusedAsync(
        Watcher watcher,
        string code,
        string type,
        string id
    )
    {
        HubException refused = await Assert.ThrowsAsync<HubException>(() =>
            watcher.Connection.InvokeAsync("Watch", type, id)
        );
        Assert.EndsWith(code, refused.Message, StringComparison.Ordinal);
    }

    private sealed class FailingGroups : IGroupManager
    {
        public List<string> Removed { get; } = [];

        public bool RemoveFails { get; init; }

        public Task AddToGroupAsync(
            string connectionId,
            string groupName,
            CancellationToken cancellationToken = default
        ) => throw new InvalidOperationException("down");

        public Task RemoveFromGroupAsync(
            string connectionId,
            string groupName,
            CancellationToken cancellationToken = default
        )
        {
            if (RemoveFails)
            {
                throw new InvalidOperationException("down");
            }
            Removed.Add(groupName);
            return Task.CompletedTask;
        }
    }

    private sealed class FailingHub(
        IHubContext<TasselliPresenceHub> hub,
        IGroupManager groups
    ) : IHubContext<TasselliPresenceHub>
    {
        public IHubClients Clients => hub.Clients;

        public IGroupManager Groups => groups;
    }

    private sealed class Watcher : IAsyncDisposable
    {
        private readonly Channel<JsonElement> _notices =
            Channel.CreateUnbounded<JsonElement>();
        private readonly TaskCompletionSource _denied = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public HubConnection Connection { get; }

        public bool HasMore => _notices.Reader.TryPeek(out _);

        public bool WasDenied => _denied.Task.IsCompleted;

        private Watcher(HubConnection connection)
        {
            Connection = connection;
            connection.On<JsonElement>("changed", notice =>
                _notices.Writer.TryWrite(notice)
            );
            connection.On("denied", () => _denied.TrySetResult());
        }

        public static async Task<Watcher> StartAsync(
            PresenceHost host,
            string caller,
            string? scope = null
        )
        {
            Watcher watcher = new(host.Connect(caller, scope));
            await watcher.Connection.StartAsync();
            return watcher;
        }

        public async Task<JsonElement> NextAsync() =>
            await _notices
                .Reader.ReadAsync()
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(5));

        public Task DeniedAsync() =>
            _denied.Task.WaitAsync(TimeSpan.FromSeconds(5));

        public ValueTask DisposeAsync() => Connection.DisposeAsync();
    }
}
