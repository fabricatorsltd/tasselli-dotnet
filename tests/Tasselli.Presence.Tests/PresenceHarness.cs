using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Notifications;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Presence;
using Tasselli.Integrations.Tests;

namespace Tasselli.Presence.Tests;

// The presence service over the memory store, a manual clock, a scripted
// authorizer and a channel that records every notice.
internal sealed class PresenceHarness : IAsyncDisposable
{
    public const string Authority = "https://id.example";

    private readonly ServiceProvider _services;

    public ManualClock Clock { get; } = new();

    public ScriptedAuthorizer Authorizer { get; } = new();

    public RecordingChannel Notices { get; } = new();

    public LogSink Logs { get; } = new();

    public IServiceProvider Services => _services;

    public IPresenceStore Store =>
        _services.GetRequiredService<IPresenceStore>();

    public PresenceHarness(
        Action<PresenceOptions>? configure = null,
        Action<IServiceCollection>? services = null
    )
    {
        ServiceCollection collection = new();
        collection.AddLogging(logging => logging.AddProvider(Logs));
        collection.AddSingleton<TimeProvider>(Clock);
        collection.AddSingleton<IPresenceAuthorizer>(Authorizer);
        collection.AddSingleton<IPresenceNoticeChannel>(Notices);
        collection.AddTasselliPresence(configure);
        collection.AddTasselliPresenceMemoryStore();
        services?.Invoke(collection);
        _services = collection.BuildServiceProvider(validateScopes: true);
    }

    public static PresenceResource Resource(
        string id = "8812",
        string tenant = "t-42",
        string company = "c-7",
        string app = "crm",
        string type = "order"
    ) => new(tenant, company, app, type, id);

    public static string Key(PresenceResource resource) =>
        PresenceKeys.ResourceKey(resource);

    public static PresenceCaller Caller(
        int user,
        int session = 1,
        bool impersonated = false
    ) =>
        new(Subject(user), Id(user * 1000 + session))
        {
            Impersonated = impersonated,
        };

    public static AuthenticationSubject Subject(int user) =>
        new(Authority, Id(user));

    public static string Client(int number) =>
        "client-"
        + number.ToString(
            "D10",
            System.Globalization.CultureInfo.InvariantCulture
        );

    public static Guid Id(int value) =>
        new(value, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]);

    public async Task<PresenceSnapshot> BeatAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string clientId,
        PresenceState state = PresenceState.Viewing
    )
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IPresence>()
            .BeatAsync(caller, resource, clientId, state);
    }

    public async Task LeaveAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string clientId
    )
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        await scope
            .ServiceProvider.GetRequiredService<IPresence>()
            .LeaveAsync(caller, resource, clientId);
    }

    public async Task<PresenceSnapshot> ReadAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string? clientId = null
    )
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IPresence>()
            .ReadAsync(caller, resource, clientId);
    }

    public Task<int> SweepAsync() =>
        _services
            .GetServices<Microsoft.Extensions.Hosting.IHostedService>()
            .OfType<PresenceSweep>()
            .Single()
            .SweepOnceAsync(default);

    public Task EndAsync(SessionEnd end) =>
        _services
            .GetServices<ISessionEndChannel>()
            .OfType<PresenceSessionEndChannel>()
            .Single()
            .PublishAsync(end, default);

    public ValueTask DisposeAsync() => _services.DisposeAsync();

    internal sealed class ScriptedAuthorizer : IPresenceAuthorizer
    {
        public Func<
            AuthenticationSubject,
            PresenceResource,
            CancellationToken,
            ValueTask<PresenceAccess>
        > Answer { get; set; } =
            (_, _, _) => ValueTask.FromResult(PresenceAccess.Shared);

        public int Calls { get; private set; }

        public static PresenceAccess Agent { get; } =
            new(true, "agent", ImmutableHashSet.Create("agent", "customer"));

        public static PresenceAccess Customer { get; } =
            new(true, "customer", ImmutableHashSet<string>.Empty);

        public ValueTask<PresenceAccess> AuthorizeAsync(
            AuthenticationSubject subject,
            PresenceResource resource,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return Answer(subject, resource, cancellationToken);
        }

        // Users 1 to 9 are agents, 10 and above customers.
        public void Helpdesk() =>
            Answer = (subject, _, _) =>
                ValueTask.FromResult(Number(subject) < 10 ? Agent : Customer);

        private static int Number(AuthenticationSubject subject) =>
            BitConverter.ToInt32(subject.UserId.ToByteArray(), 0);
    }

    internal sealed class RecordingChannel : IPresenceNoticeChannel
    {
        public ConcurrentQueue<(
            string Key,
            string Group,
            RealtimeNotice Notice
        )> Sent { get; } = [];

        public Func<Task>? Fault { get; set; }

        public async Task SendAsync(
            string resourceKey,
            string group,
            RealtimeNotice notice,
            CancellationToken cancellationToken
        )
        {
            if (Fault is not null)
            {
                await Fault();
            }
            Sent.Enqueue((resourceKey, group, notice));
        }

        public string[] Groups(string key) =>
            [.. Sent.Where(sent => sent.Key == key).Select(sent => sent.Group)];

        public void Clear() => Sent.Clear();
    }

    internal sealed class LogSink : ILoggerProvider
    {
        public ConcurrentQueue<(
            LogLevel Level,
            string Message
        )> Entries { get; } = [];

        public ILogger CreateLogger(string categoryName) => new Logger(this);

        public void Dispose() { }

        private sealed class Logger(LogSink sink) : ILogger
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
                sink.Entries.Enqueue(
                    (logLevel, formatter(state, exception) + exception)
                );
        }
    }
}
