using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Application.Usage;
using Tasselli.Infrastructure.Usage;
using Tasselli.Integrations.Tests;

namespace Tasselli.Search.Tests;

// How a usage test reaches its store.
public enum StoreKind
{
    Memory,
    Sqlite,
    Server,
}

internal sealed class UsageContext(DbContextOptions<UsageContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new UsageEntryConfiguration());
        modelBuilder.ApplyConfiguration(new UsageOptOutConfiguration());
    }
}

// One usage database on SQLite (a temporary file) or on the disposable test
// server, and as many store instances over it as a test asks for.
internal sealed class UsageDatabase : IAsyncDisposable
{
    private readonly bool _server;
    private readonly string? _file;
    private readonly DbContextOptions<UsageContext> _options;

    public FaultInjector Faults { get; } = new();

    private UsageDatabase(bool server)
    {
        _server = server;
        DbContextOptionsBuilder<UsageContext> options = new();
        if (server)
        {
            TestServer.UseConnection(
                options,
                TestServer.ConnectionString(TestServer.NewDatabase("usage"))
            );
        }
        else
        {
            _file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-usage-" + Guid.NewGuid().ToString("N") + ".db"
            );
            options.UseSqlite("Data Source=" + _file + ";Pooling=False");
        }
        options.AddInterceptors(Faults);
        _options = options.Options;
    }

    public static async Task<UsageDatabase> CreateAsync(bool server)
    {
        UsageDatabase database = new(server);
        await using UsageContext context = database.Open();
        await context.Database.EnsureCreatedAsync();
        return database;
    }

    public UsageContext Open() => new(_options);

    public IDbContextFactory<UsageContext> Factory() => new FactoryOf(this);

    public EfUsageStore<UsageContext> Store() => new(Factory());

    public async ValueTask DisposeAsync()
    {
        if (_server)
        {
            await using UsageContext context = Open();
            await context.Database.EnsureDeletedAsync();
        }
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }

    // Fails every command on the usage tables while on, as a busy SQLite
    // database or a SQL Server deadlock victim does.
    internal sealed class FaultInjector : DbCommandInterceptor
    {
        public bool On { get; set; }

        // While set, fails only the deletes on the usage tables, with this.
        public Exception? Deletes { get; set; }

        // While on, the most parameters of any one command are recorded.
        public bool Measure { get; set; }

        public int MostParameters { get; private set; }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<object>
        > ScalarExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result,
            CancellationToken cancellationToken = default
        )
        {
            Fail(command);
            return ValueTask.FromResult(result);
        }

        private void Fail(DbCommand command)
        {
            if (Measure)
            {
                MostParameters = Math.Max(
                    MostParameters,
                    command.Parameters.Count
                );
            }
            if (
                Deletes is { } failure
                && command.CommandText.Contains(
                    "DELETE FROM",
                    StringComparison.Ordinal
                )
            )
            {
                throw failure;
            }
            if (
                On
                && command.CommandText.Contains(
                    "usage_",
                    StringComparison.Ordinal
                )
            )
            {
                throw new Busy();
            }
        }

        internal sealed class Busy() : DbException("database is locked");
    }

    private sealed class FactoryOf(UsageDatabase database)
        : IDbContextFactory<UsageContext>
    {
        public UsageContext CreateDbContext() => database.Open();
    }
}

internal sealed class ScriptedResolver : IUsageItemResolver
{
    // Items the person may see, by key; anything else is hidden.
    public Dictionary<UsageKey, UsageItem> Visible { get; } = [];

    public HashSet<UsageKey> Gone { get; } = [];

    public Func<
        IReadOnlyList<UsageKey>,
        CancellationToken,
        Task<UsageResolution?>
    >? Override { get; set; }

    public ConcurrentQueue<UsageKey[]> Asked { get; } = [];

    public async ValueTask<UsageResolution> ResolveAsync(
        UsageCaller caller,
        WorkScope scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken
    )
    {
        Asked.Enqueue([.. keys]);
        if (Override is not null)
        {
            return (await Override(keys, cancellationToken))!;
        }
        return new UsageResolution([
            .. keys.Where(Visible.ContainsKey).Select(key => Visible[key]),
        ])
        {
            Forget = [.. keys.Where(Gone.Contains)],
        };
    }

    public static UsageItem Item(UsageKind kind, string id) =>
        new(new(kind, id), "Title " + id, "/" + id.Replace(':', '/'));

    public void Show(params UsageKey[] keys)
    {
        foreach (UsageKey key in keys)
        {
            Visible[key] = Item(key.Kind, key.Id);
        }
    }
}

// The usage service over a memory or an EF store, a clock that moves by hand
// and a scripted resolver.
internal sealed class UsageHarness : IAsyncDisposable
{
    public const string Authority = "https://id.example";

    private readonly ServiceProvider _services;
    private IServiceScope? _scope;

    public AnyClock Clock { get; } = new();

    public ScriptedResolver Resolver { get; } = new();

    public LogSink Logs { get; } = new();

    public IServiceProvider Services => _services;

    public UsageDatabase? Database { get; }

    public IUsageStore Store =>
        (
            _scope ??= _services.CreateScope()
        ).ServiceProvider.GetRequiredService<IUsageStore>();

    private UsageHarness(
        UsageDatabase? database,
        Action<UsageOptions>? configure,
        Action<IServiceCollection>? register
    )
    {
        Database = database;
        ServiceCollection collection = new();
        collection.AddLogging(logging => logging.AddProvider(Logs));
        collection.AddSingleton<TimeProvider>(Clock);
        collection.AddSingleton<IUsageItemResolver>(Resolver);
        collection.AddTasselliUsage(configure);
        if (database is null)
        {
            collection.AddTasselliUsageMemoryStore();
        }
        else
        {
            collection.AddSingleton(database.Factory());
            collection.AddTasselliUsageStore<UsageContext>();
        }
        register?.Invoke(collection);
        _services = collection.BuildServiceProvider(validateScopes: true);
    }

    public static async Task<UsageHarness> CreateAsync(
        StoreKind kind,
        Action<UsageOptions>? configure = null,
        Action<IServiceCollection>? register = null
    )
    {
#pragma warning disable CA2000 // The harness owns the database and disposes it.
        UsageDatabase? database = kind switch
        {
            StoreKind.Memory => null,
            StoreKind.Sqlite => await UsageDatabase.CreateAsync(false),
            _ => await UsageDatabase.CreateAsync(true),
        };
#pragma warning restore CA2000
        UsageHarness harness = new(database, configure, register);
        foreach (
            IHostedLifecycleService service in harness
                ._services.GetServices<IHostedService>()
                .OfType<IHostedLifecycleService>()
        )
        {
            await service.StartingAsync(default);
        }
        return harness;
    }

    public static AuthenticationSubject Subject(int user) =>
        new(Authority, Id(user));

    public static Guid Id(int value) =>
        new(value, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]);

    public static UsageCaller Caller(int user = 1, bool impersonated = false) =>
        new(Subject(user), Id(user * 1000 + 1)) { Impersonated = impersonated };

    public static WorkScope Scope(
        string tenant = "t-42",
        string company = "c-7",
        string app = "crm"
    ) => new(tenant, company, app);

    public static UsageKey Page(string id) => new(UsageKind.Page, id);

    public static UsageKey Action(string id) => new(UsageKind.Action, id);

    public static UsageKey Record(string id) => new(UsageKind.Record, id);

    public Task RecordAsync(
        UsageCaller caller,
        WorkScope scope,
        params UsageKey[] keys
    ) => With(memory => memory.RecordAsync(caller, scope, keys));

    public Task<UsageList> FrequentAsync(
        UsageCaller caller,
        WorkScope scope,
        int limit = 10,
        UsageKind? kind = null
    ) => With(memory => memory.ReadFrequentAsync(caller, scope, kind, limit));

    public Task<UsageList> RecentAsync(
        UsageCaller caller,
        WorkScope scope,
        int limit = 10,
        UsageKind? kind = null
    ) => With(memory => memory.ReadRecentAsync(caller, scope, kind, limit));

    public async Task With(Func<IUsageMemory, Task> action)
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<IUsageMemory>());
    }

    public async Task<T> With<T>(Func<IUsageMemory, Task<T>> action)
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await action(
            scope.ServiceProvider.GetRequiredService<IUsageMemory>()
        );
    }

    // The rows of one subject in one scope, in the store's rank order.
    public async Task<IReadOnlyList<UsageRow>> RowsAsync(
        int user,
        WorkScope scope,
        UsageOrder order = UsageOrder.Rank
    ) =>
        await Store.ListAsync(
            UsageKeys.SubjectKey(Subject(user)),
            UsageKeys.ScopeKey(scope),
            null,
            order,
            0,
            1000
        );

    public async Task<UsageSweepResult> SweepAsync()
    {
        UsageSweep sweep = _services
            .GetServices<IHostedService>()
            .OfType<UsageSweep>()
            .Single();
        return await sweep.SweepOnceAsync(default);
    }

    public async ValueTask DisposeAsync()
    {
        _scope?.Dispose();
        await _services.DisposeAsync();
        if (Database is not null)
        {
            await Database.DisposeAsync();
        }
    }
}
