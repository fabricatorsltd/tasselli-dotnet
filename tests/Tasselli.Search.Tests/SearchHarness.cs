using System.Collections.Concurrent;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Search;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Search.Tests;

internal sealed class AnyClock : TimeProvider
{
    private long _ticks = new DateTimeOffset(
        2026,
        12,
        19,
        9,
        0,
        0,
        TimeSpan.Zero
    ).UtcTicks;

    public override DateTimeOffset GetUtcNow() =>
        new(Interlocked.Read(ref _ticks), TimeSpan.Zero);

    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
}

// Marks of the scripted providers: one generic class, one type per tag, so
// the container resolves each provider by its own type.
internal sealed class TagA;

internal sealed class TagB;

internal sealed class TagC;

internal sealed class TagD;

internal sealed class TagE;

internal sealed class Script
{
    public Func<
        SearchQuery,
        CancellationToken,
        Task<IReadOnlyList<SearchHit>>
    > Run { get; set; } =
        (_, _) => Task.FromResult<IReadOnlyList<SearchHit>>([]);

    private int _constructed;
    private int _calls;
    private int _disposed;

    public ConcurrentQueue<SearchQuery> Queries { get; } = [];

    // The container of the provider's own scope, for state checks.
    public IServiceProvider? Services { get; set; }

    public int Constructed => Volatile.Read(ref _constructed);

    public int Calls => Volatile.Read(ref _calls);

    public int Disposed => Volatile.Read(ref _disposed);

    public void NoteConstructed() => Interlocked.Increment(ref _constructed);

    public void NoteCall() => Interlocked.Increment(ref _calls);

    public void NoteDisposed() => Interlocked.Increment(ref _disposed);
}

internal sealed class Scripts
{
    private readonly ConcurrentDictionary<Type, Script> _scripts = new();

    public Script Of<TTag>() => _scripts.GetOrAdd(typeof(TTag), _ => new());
}

internal sealed class ScriptedProvider<TTag>(
    Scripts scripts,
    IServiceProvider services
) : ISearchProvider, IDisposable
{
    private readonly Script _script = scripts.Of<TTag>();

    public Task<IReadOnlyList<SearchHit>> SearchAsync(
        SearchQuery query,
        CancellationToken cancellationToken
    )
    {
        _script.NoteCall();
        _script.Services = services;
        _script.Queries.Enqueue(query);
        return _script.Run(query, cancellationToken);
    }

    public void Dispose() => _script.NoteDisposed();

    internal static ScriptedProvider<TTag> Create(
        Scripts scripts,
        IServiceProvider services
    )
    {
        scripts.Of<TTag>().NoteConstructed();
        return new ScriptedProvider<TTag>(scripts, services);
    }
}

// Grants what Granted holds and counts every check by permission id.
internal sealed class ScriptedPermissions : IPermissionAuthorizer
{
    public HashSet<string> Granted { get; } =
        new(StringComparer.Ordinal)
        {
            "orders.read",
            "customers.read",
            "invoices.read",
            "everyone.search",
        };

    public ConcurrentQueue<string> Checked { get; } = [];

    public Func<
        PermissionRequest,
        CancellationToken,
        Task<bool>
    >? Fault { get; set; }

    public async Task<bool> IsGrantedAsync(
        PermissionRequest request,
        CancellationToken cancellationToken = default
    )
    {
        Checked.Enqueue(request.Permission.Id);
        if (Fault is not null)
        {
            return await Fault(request, cancellationToken);
        }
        return Granted.Contains(request.Permission.Id);
    }
}

internal sealed class LogSink : ILoggerProvider
{
    public ConcurrentQueue<(LogLevel Level, string Message)> Entries { get; } =
    [];

    public string All =>
        string.Join('\n', Entries.Select(entry => entry.Message));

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

// The search service over scripted providers, a scripted permission
// authorizer and a clock that only moves when a test moves it. The start
// check runs, so the options snapshot exists.
internal sealed class SearchHarness : IAsyncDisposable
{
    public const string Authority = "https://id.example";

    private ServiceProvider? _services;
    private readonly ServiceCollection _collection = new();

    public AnyClock Clock { get; } = new();

    public Scripts Scripts { get; } = new();

    public ScriptedPermissions Permissions { get; } = new();

    public LogSink Logs { get; } = new();

    public IServiceProvider Services =>
        _services ?? throw new InvalidOperationException("Not started.");

    public IServiceCollection Collection => _collection;

    public SearchHarness(
        Action<SearchOptions>? configure = null,
        Action<IServiceCollection>? services = null
    )
    {
        _collection.AddLogging(logging => logging.AddProvider(Logs));
        _collection.AddSingleton<TimeProvider>(Clock);
        _collection.AddSingleton(Scripts);
        _collection.AddSingleton<IPermissionAuthorizer>(Permissions);
        _collection.AddTasselliAuthorization(
            new PermissionDefinition("orders.read", "test", "Orders."),
            new PermissionDefinition("customers.read", "test", "Customers."),
            new PermissionDefinition("invoices.read", "test", "Invoices."),
            new PermissionDefinition("everyone.search", "test", "Everyone.")
        );
        _collection.AddTasselliSearch(configure);
        services?.Invoke(_collection);
    }

    public static SearchProviderDescriptor Descriptor(
        string id,
        string permission,
        string type
    ) => new(id, [permission], [type]);

    public SearchHarness Provider<TTag>(SearchProviderDescriptor descriptor)
    {
        _collection.AddTasselliSearchProvider<ScriptedProvider<TTag>>(
            descriptor
        );
        _collection.AddScoped(provider =>
            ScriptedProvider<TTag>.Create(
                provider.GetRequiredService<Scripts>(),
                provider
            )
        );
        return this;
    }

    public async Task<SearchHarness> StartAsync()
    {
        _services = _collection.BuildServiceProvider(validateScopes: true);
        foreach (
            IHostedLifecycleService service in _services
                .GetServices<IHostedService>()
                .OfType<IHostedLifecycleService>()
        )
        {
            await service.StartingAsync(default);
        }
        return this;
    }

    public static PermissionActor Actor(int user = 1) =>
        new(Authority, "user-" + user, PermissionActorKind.Human);

    public static SearchCaller Caller(
        int user = 1,
        bool impersonated = false
    ) =>
        new(
            new AuthenticationSubject(Authority, Id(user)),
            Id(user * 1000 + 1),
            Actor(user),
            null
        )
        {
            Impersonated = impersonated,
        };

    public static WorkScope Scope(string tenant = "t-42") =>
        new(tenant, "c-7", "crm");

    public static Guid Id(int value) =>
        new(value, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]);

    public async Task<SearchAnswer> SearchAsync(
        string text,
        int limit = 50,
        SearchCaller? caller = null,
        CancellationToken cancellationToken = default
    )
    {
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<ISearch>()
            .SearchAsync(
                caller ?? Caller(),
                Scope(),
                text,
                limit,
                cancellationToken
            );
    }

    public static SearchHit Hit(
        string type,
        string id,
        double score,
        string title = "Title"
    ) => new(type, id, title, score) { Link = "/" + type + "/" + id };

    public static Func<
        SearchQuery,
        CancellationToken,
        Task<IReadOnlyList<SearchHit>>
    > Returns(params SearchHit[] hits) =>
        (_, _) => Task.FromResult<IReadOnlyList<SearchHit>>(hits);

    public async ValueTask DisposeAsync()
    {
        if (_services is not null)
        {
            await _services.DisposeAsync();
        }
    }

    // The standard three: orders (type order), customers and invoices.
    public SearchHarness Standard() =>
        Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .Provider<TagB>(
                Descriptor("customers", "customers.read", "customer")
            )
            .Provider<TagC>(Descriptor("invoices", "invoices.read", "invoice"));
}
