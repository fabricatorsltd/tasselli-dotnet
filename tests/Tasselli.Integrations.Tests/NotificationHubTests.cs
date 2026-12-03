using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Notifications.AspNetCore;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The notification hub of NT 9.7 and 10.1: Watch joins the hashed groups,
// leaves the previous ones, is rate limited, and its refusals reach the .NET
// client and the JSON hub protocol as sent with detailed errors off.
public sealed class NotificationHubTests
{
    private const string Route = "/hubs/notifications";

    [Fact]
    public void GroupNamesAndSubjectKeysArePinned()
    {
        Assert.Equal(
            "tasselli-inbox:3afaf96d5216a5677dee75185ec688e05ed2574be0914378caab685b5ef0e068",
            InboxRealtimeGroups.Name(
                "app",
                "a/1",
                InboxAudienceKind.Group,
                "team"
            )
        );
        Assert.Equal(
            "e9d9395b73c2f0fcf7e4b0bafced0adc9735b6f2e4419637619fc350529c4cdf",
            InboxRealtimeGroups.SubjectKey(Subject(1))
        );
        Assert.NotEqual(
            InboxRealtimeGroups.Name(
                "app",
                "a/1",
                InboxAudienceKind.Group,
                "k"
            ),
            InboxRealtimeGroups.Name(
                "app",
                "a/1",
                InboxAudienceKind.Subject,
                "k"
            )
        );
    }

    [Fact]
    public async Task HubMappingThrowsWithoutAPolicyOrTheNotificationServices()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await using WebApplication app = await StartAsync(fixture);
        Assert.ThrowsAny<ArgumentException>(() =>
            app.MapTasselliNotificationHub("/other", " ")
        );
        WebApplicationBuilder bare = WebApplication.CreateBuilder();
        bare.WebHost.UseTestServer();
        bare.Services.AddTasselliNotificationHub();
        bare.Services.AddSingleton<IInboxAccess>(new FakeAccess());
        await using WebApplication partial = bare.Build();
        Assert.Throws<InvalidOperationException>(() =>
            partial.MapTasselliNotificationHub(Route, "notifications")
        );
    }

    [Fact]
    public async Task TheSubjectKeyIsTheAudienceKeyTheStoreKeeps()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await fixture.PublishAsync(Publication("a/1", "first"));
        await using DbContext context = fixture.Open(0);
        Assert.Equal(
            InboxRealtimeGroups.SubjectKey(Subject(1)),
            (await context.Set<NotificationRecord>().SingleAsync()).AudienceKey
        );
    }

    [Fact]
    public async Task WatchJoinsTheHashedGroupsLeavesThePreviousOnesAndIsRateLimited()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            null,
            new InboxGroup("team", fixture.Clock.Now)
        );
        fixture.Access.Reader("ada", "b/2", Subject(1));
        await using WebApplication app = await StartAsync(fixture);
        IHubContext<TasselliNotificationHub> hub =
            app.Services.GetRequiredService<
                IHubContext<TasselliNotificationHub>
            >();
        string subject = InboxRealtimeGroups.SubjectKey(Subject(1));
        string a = InboxRealtimeGroups.Name(
            "app",
            "a/1",
            InboxAudienceKind.Subject,
            subject
        );
        string account = InboxRealtimeGroups.Name(
            "app",
            NotificationKeys.AccountScope,
            InboxAudienceKind.Subject,
            subject
        );
        string team = InboxRealtimeGroups.Name(
            "app",
            "a/1",
            InboxAudienceKind.Group,
            "team"
        );
        string b = InboxRealtimeGroups.Name(
            "app",
            "b/2",
            InboxAudienceKind.Subject,
            subject
        );
        await using HubConnection connection = Connect(app, "ada");
        var notices = Channel.CreateUnbounded<long>();
        connection.On<JsonElement>("inbox", notice =>
            notices.Writer.TryWrite(notice.GetProperty("v").GetInt64())
        );
        await connection.StartAsync();

        // Nothing is joined before Watch.
        await SendAsync(hub, a, 0);
        await connection.InvokeAsync("Watch", "a/1");
        await SendAsync(hub, b, 1);
        await SendAsync(hub, a, 2);
        await SendAsync(hub, account, 3);
        await SendAsync(hub, team, 4);
        Assert.Equal(2, await NextAsync(notices));
        Assert.Equal(3, await NextAsync(notices));
        Assert.Equal(4, await NextAsync(notices));

        // A second Watch within two seconds is refused and leaves the groups.
        HubException limited = await Assert.ThrowsAsync<HubException>(() =>
            connection.InvokeAsync("Watch", "b/2")
        );
        Assert.EndsWith(
            NotificationErrors.Unavailable,
            limited.Message,
            StringComparison.Ordinal
        );
        await SendAsync(hub, a, 5);

        fixture.Clock.Advance(TasselliNotificationHub.WatchInterval);
        await connection.InvokeAsync("Watch", "b/2");
        await SendAsync(hub, team, 6);
        await SendAsync(hub, account, 7);
        await SendAsync(hub, b, 8);
        Assert.Equal(7, await NextAsync(notices));
        Assert.Equal(8, await NextAsync(notices));
        // The refused Watch never reached the port.
        Assert.Equal(2, fixture.Access.ReaderCalls);
    }

    [Fact]
    public async Task ADispatchedNoticeReachesTheWatchersOfItsGroupOnly()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            null,
            new InboxGroup("team", fixture.Clock.Now.AddMinutes(-1))
        );
        fixture.Access.Reader("bob", "b/2", Subject(2));
        // Same scope, another subject, not in the team.
        fixture.Access.Reader("cy", "a/1", Subject(3));
        await using WebApplication app = await StartAsync(
            fixture,
            dispatcher: true
        );
        Assert.IsNotType<FakeChannel>(
            app.Services.GetRequiredService<IInboxRealtimeChannel>()
        );
        NotificationDispatcher dispatcher =
            app.Services.GetRequiredService<NotificationDispatcher>();
        await using HubConnection ada = Connect(app, "ada");
        await using HubConnection bob = Connect(app, "bob");
        await using HubConnection cy = Connect(app, "cy");
        var adaNotices = Channel.CreateUnbounded<long>();
        var bobNotices = Channel.CreateUnbounded<long>();
        var cyNotices = Channel.CreateUnbounded<long>();
        ada.On<JsonElement>("inbox", notice =>
            adaNotices.Writer.TryWrite(notice.GetProperty("v").GetInt64())
        );
        bob.On<JsonElement>("inbox", notice =>
            bobNotices.Writer.TryWrite(notice.GetProperty("v").GetInt64())
        );
        cy.On<JsonElement>("inbox", notice =>
            cyNotices.Writer.TryWrite(notice.GetProperty("v").GetInt64())
        );
        await ada.StartAsync();
        await bob.StartAsync();
        await cy.StartAsync();
        await ada.InvokeAsync("Watch", "a/1");
        await bob.InvokeAsync("Watch", "b/2");
        await cy.InvokeAsync("Watch", "a/1");
        await fixture.PublishAsync(
            Publication("a/1", "group", InboxAudience.ForGroup("team"))
        );
        await fixture.PublishAsync(Publication("a/1", "subject"));

        Assert.Equal(2, await dispatcher.SendRealtimeAsync(new(0), default));

        long first = await NextAsync(adaNotices);
        long second = await NextAsync(adaNotices);
        Assert.NotEqual(first, second);
        // The other scope's watcher and the same scope's watcher outside
        // the team got nothing: the first notice each reads is a marker sent
        // after the dispatch.
        IHubContext<TasselliNotificationHub> hub =
            app.Services.GetRequiredService<
                IHubContext<TasselliNotificationHub>
            >();
        await SendAsync(
            hub,
            InboxRealtimeGroups.Name(
                "app",
                "b/2",
                InboxAudienceKind.Subject,
                InboxRealtimeGroups.SubjectKey(Subject(2))
            ),
            42
        );
        await SendAsync(
            hub,
            InboxRealtimeGroups.Name(
                "app",
                "a/1",
                InboxAudienceKind.Subject,
                InboxRealtimeGroups.SubjectKey(Subject(3))
            ),
            43
        );
        Assert.Equal(42, await NextAsync(bobNotices));
        Assert.Equal(43, await NextAsync(cyNotices));
        await using DbContext context = fixture.Open(0);
        NotificationDeliveryRecord[] realtime = await context
            .Set<NotificationDeliveryRecord>()
            .Where(row => row.Channel == NotificationDeliveryChannel.Realtime)
            .ToArrayAsync();
        Assert.Equal(2, realtime.Length);
        Assert.All(realtime, row =>
            Assert.Equal(NotificationDeliveryState.Done, row.State)
        );
    }

    [Fact]
    public async Task DeniedAndUnavailableReachTheDotNetClientAsSent()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Reader("ada", "a/1", Subject(1));
        await using WebApplication app = await StartAsync(fixture);
        // A channel the host registered first wins over the hub's.
        Assert.Same(
            fixture.Channel,
            app.Services.GetRequiredService<IInboxRealtimeChannel>()
        );
        await using HubConnection connection = Connect(app, "ada");
        await connection.StartAsync();

        foreach (
            string scope in new[] { "tasselli:account", "not a scope", "c/3" }
        )
        {
            fixture.Clock.Advance(TasselliNotificationHub.WatchInterval);
            Assert.Equal(
                Expected(NotificationErrors.Denied),
                (
                    await Assert.ThrowsAsync<HubException>(() =>
                        connection.InvokeAsync("Watch", scope)
                    )
                ).Message
            );
        }
        fixture.Clock.Advance(TasselliNotificationHub.WatchInterval);
        fixture.Access.ReaderFailure = new InvalidOperationException(
            "a port detail"
        );
        Assert.Equal(
            Expected(NotificationErrors.Unavailable),
            (
                await Assert.ThrowsAsync<HubException>(() =>
                    connection.InvokeAsync("Watch", "a/1")
                )
            ).Message
        );
        fixture.Access.ReaderFailure = null;
        fixture.Access.ReaderHangs = true;
        fixture.Clock.Advance(TasselliNotificationHub.WatchInterval);
        Assert.Equal(
            Expected(NotificationErrors.Unavailable),
            (
                await Assert.ThrowsAsync<HubException>(() =>
                    connection.InvokeAsync("Watch", "a/1")
                )
            ).Message
        );
        Assert.Equal(HubConnectionState.Connected, connection.State);
    }

    // What a JSON hub protocol client (the browser library and the kit's
    // stream) reads: the completion's error string.
    [Fact]
    public async Task DeniedAndUnavailableReachTheJsonProtocolAsSent()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Reader("ada", "a/1", Subject(1));
        await using WebApplication app = await StartAsync(fixture);
        WebSocketClient client = app.GetTestServer().CreateWebSocketClient();
        client.ConfigureRequest = request =>
            request.Headers["X-Reader"] = "ada";
        using WebSocket socket = await client.ConnectAsync(
            new Uri("ws://localhost" + Route),
            CancellationToken.None
        );
        await WriteAsync(socket, """{"protocol":"json","version":1}""");
        Assert.Equal("{}", await ReadAsync(socket));

        await WriteAsync(
            socket,
            """{"type":1,"invocationId":"1","target":"Watch","arguments":["c/3"]}"""
        );
        Assert.Equal(
            Expected(NotificationErrors.Denied),
            await CompletionErrorAsync(socket)
        );
        await WriteAsync(
            socket,
            """{"type":1,"invocationId":"2","target":"Watch","arguments":["a/1"]}"""
        );
        Assert.Equal(
            Expected(NotificationErrors.Unavailable),
            await CompletionErrorAsync(socket)
        );
        fixture.Clock.Advance(TasselliNotificationHub.WatchInterval);
        await WriteAsync(
            socket,
            """{"type":1,"invocationId":"3","target":"Watch","arguments":["a/1"]}"""
        );
        Assert.Null(await CompletionErrorAsync(socket));
    }

    [Fact]
    public async Task AReaderFailureIsLoggedWithItsTypeOnly()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Reader("ada", "a/1", Subject(1));
        fixture.Access.ReaderFailure = new InvalidOperationException("secret");
        using var logs = new HubLogs();
        await using WebApplication app = await StartAsync(fixture, logs);
        await using HubConnection connection = Connect(app, "ada");
        await connection.StartAsync();

        await Assert.ThrowsAsync<HubException>(() =>
            connection.InvokeAsync("Watch", "a/1")
        );
        (LogLevel level, string message, Exception? error) = Assert.Single(
            logs.Entries
        );
        Assert.Equal(LogLevel.Warning, level);
        Assert.Contains(
            nameof(InvalidOperationException),
            message,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("secret", message, StringComparison.Ordinal);
        Assert.Null(error);
    }

    private static string Expected(string code) =>
        "An unexpected error occurred invoking 'Watch' on the server. HubException: "
        + code;

    // With dispatcher, the hub's own channel replaces the fixture's fake and
    // the dispatcher is resolvable without its hosted loop, so a test passes
    // the database itself.
    private static async Task<WebApplication> StartAsync(
        NotificationStoreFixture fixture,
        ILoggerProvider? logs = null,
        bool dispatcher = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        if (logs is not null)
        {
            builder.Logging.AddProvider(logs);
        }
        fixture.AddServices(builder.Services);
        if (dispatcher)
        {
            builder.Services.RemoveAll<IInboxRealtimeChannel>();
            builder.Services.AddSingleton<NotificationDispatcher>();
        }
        builder.Services.AddTasselliNotificationHub();
        builder
            .Services.AddAuthentication("reader")
            .AddScheme<
                AuthenticationSchemeOptions,
                NotificationHttpTests.ReaderAuthentication
            >("reader", null);
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("notifications", policy =>
                policy.RequireAuthenticatedUser()
            );
        WebApplication app = builder.Build();
        app.UseWebSockets();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapTasselliNotificationHub(Route, "notifications");
        await app.StartAsync();
        return app;
    }

    private static HubConnection Connect(WebApplication app, string reader) =>
        new HubConnectionBuilder()
            .WithUrl("http://localhost" + Route, options =>
            {
                options.HttpMessageHandlerFactory = _ =>
                    app.GetTestServer().CreateHandler();
                options.Transports = HttpTransportType.LongPolling;
                options.Headers["X-Reader"] = reader;
            })
            .Build();

    private static Task SendAsync(
        IHubContext<TasselliNotificationHub> hub,
        string group,
        long v
    ) => hub.Clients.Group(group).SendAsync("inbox", new { v });

    private static async Task<long> NextAsync(Channel<long> notices) =>
        await notices
            .Reader.ReadAsync()
            .AsTask()
            .WaitAsync(TimeSpan.FromSeconds(5));

    private static Task WriteAsync(WebSocket socket, string message) =>
        socket.SendAsync(
            Encoding.UTF8.GetBytes(message + "\u001e"),
            WebSocketMessageType.Text,
            true,
            CancellationToken.None
        );

    private static async Task<string> ReadAsync(WebSocket socket)
    {
        byte[] buffer = new byte[8192];
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(10)
        );
        var text = new StringBuilder();
        while (!text.ToString().EndsWith('\u001e'))
        {
            WebSocketReceiveResult result = await socket.ReceiveAsync(
                buffer,
                timeout.Token
            );
            text.Append(Encoding.UTF8.GetString(buffer, 0, result.Count));
        }
        return text.ToString().TrimEnd('\u001e');
    }

    // Skips pings; null when the invocation completed without an error.
    private static async Task<string?> CompletionErrorAsync(WebSocket socket)
    {
        while (true)
        {
            foreach (string frame in (await ReadAsync(socket)).Split('\u001e'))
            {
                using var json = JsonDocument.Parse(frame);
                if (json.RootElement.GetProperty("type").GetInt32() == 3)
                {
                    return json.RootElement.TryGetProperty(
                        "error",
                        out JsonElement error
                    )
                        ? error.GetString()
                        : null;
                }
            }
        }
    }

    // Records the hub's own log entries.
    private sealed class HubLogs : ILoggerProvider
    {
        public ConcurrentQueue<(
            LogLevel Level,
            string Message,
            Exception? Error
        )> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) =>
            categoryName == typeof(TasselliNotificationHub).FullName
                ? new Recorder(Entries)
                : Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

        public void Dispose() { }

        private sealed class Recorder(
            ConcurrentQueue<(LogLevel, string, Exception?)> entries
        ) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) =>
                entries.Enqueue(
                    (logLevel, formatter(state, exception), exception)
                );
        }
    }
}
