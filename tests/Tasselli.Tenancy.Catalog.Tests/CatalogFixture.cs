using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;
using Tasselli.Testing;

namespace Tasselli.Integrations.Tests;

// An account database and the databases of its tenants, on SQLite files or on
// the test server, and the hosts that use them. The note in the database of a
// tenant is its id.
internal sealed class CatalogFixture(bool server) : IAsyncDisposable
{
    // EF Core adds a name to a SQL Server connection that has none.
    private const string ServerName = ";Application Name=first";

    private readonly List<string> _databases = [];
    private readonly List<IHost> _hosts = [];
    private readonly List<IHost> _started = [];

    public ManualClock Clock { get; } = new();

    public ISecretProtector Protector { get; } =
        new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );

    /// <summary>What the hosts logged, one line for each entry.</summary>
    public ConcurrentQueue<LogLine> Logs { get; } = new();

    /// <summary>What happens before a connection opens: it can throw or hang.</summary>
    public ConnectionGate Account { get; } = new();

    public ConnectionGate Tenants { get; } = new();

    public string AccountConnection { get; private set; } = "";

    /// <summary>The connection of each tenant that was added.</summary>
    public Dictionary<string, string> Connections { get; } = [];

    public static async Task<CatalogFixture> CreateAsync(
        bool server = false,
        params string[] tenants
    )
    {
        var fixture = new CatalogFixture(server);
        fixture.AccountConnection = fixture.NewConnection("account");
        await using (AccountDb account = fixture.PlainAccount())
        {
            await account.Database.EnsureCreatedAsync();
        }
        foreach (string tenant in tenants)
        {
            await fixture.AddAsync(tenant);
        }
        return fixture;
    }

    /// <summary>Creates a tenant as the provisioning would leave it, and returns its index.</summary>
    public async Task<short> AddAsync(
        string tenantId,
        TenantState state = TenantState.Active,
        Action<TenantIdentityRecord>? identity = null,
        bool identified = true
    )
    {
        string connection = NewConnection(
            "tenant"
                + Connections.Count.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
        );
        Connections[tenantId] = connection;
        await using AccountDb account = PlainAccount();
        short index = (short)(
            (
                await account
                    .Set<TenantDatabaseRecord>()
                    .MaxAsync(row => (short?)row.Index)
                ?? 0
            ) + 1
        );
        var database = new TenantDatabaseRecord
        {
            Index = index,
            TenantId = tenantId,
            State = state,
            Step = TenantProvisioningStep.Completed,
            InstanceId = Guid.NewGuid(),
        };
        account.Add(database);
        account.Add(
            new TenantApplicationConnectionRecord
            {
                Index = index,
                CredentialVersion = 1,
                Sealed = Seal(tenantId, index, connection),
            }
        );
        await account.SaveChangesAsync();
        await using TenantDb tenant = PlainTenant(tenantId);
        await tenant.Database.EnsureCreatedAsync();
        tenant.Add(new Note { Text = tenantId });
        if (identified)
        {
            var row = new TenantIdentityRecord
            {
                TenantIdHash = TenantIdHashes.Of(tenantId),
                Index = index,
                InstanceId = database.InstanceId,
            };
            identity?.Invoke(row);
            tenant.Add(row);
        }
        await tenant.SaveChangesAsync();
        return index;
    }

    public string Seal(
        string tenantId,
        short index,
        string connection,
        TenantDatabaseAccess access = TenantDatabaseAccess.Application
    ) =>
        TenantConnectionSeal.Seal(
            Protector,
            tenantId,
            index,
            access,
            connection
        );

    /// <summary>Stores the next version of the connection of a tenant.</summary>
    public Task ReplaceAsync(string tenantId, string connection) =>
        ChangeAsync(async account =>
        {
            short index = await account
                .Set<TenantDatabaseRecord>()
                .Where(row => row.TenantId == tenantId)
                .Select(row => row.Index)
                .SingleAsync();
            TenantApplicationConnectionRecord stored = await account
                .Set<TenantApplicationConnectionRecord>()
                .SingleAsync(row => row.Index == index);
            stored.CredentialVersion++;
            stored.Sealed = Seal(tenantId, index, connection);
        });

    public Task SetStateAsync(string tenantId, TenantState state) =>
        ChangeAsync(async account =>
            (
                await account
                    .Set<TenantDatabaseRecord>()
                    .SingleAsync(row => row.TenantId == tenantId)
            ).State = state
        );

    /// <summary>Changes the catalog, as the provisioning process does.</summary>
    public async Task ChangeAsync(Func<AccountDb, Task> change)
    {
        await using AccountDb account = PlainAccount();
        await change(account);
        await account.SaveChangesAsync();
    }

    public AccountDb PlainAccount() =>
        new(Options<AccountDb>(AccountConnection));

    public TenantDb PlainTenant(string tenantId) =>
        new(Options<TenantDb>(Connections[tenantId]));

    /// <summary>The same database through a connection string that another credential would have.</summary>
    public string Rotated(string tenantId) =>
        server
            ? Connections[tenantId]
                .Replace(
                    ServerName,
                    ";Application Name=rotated",
                    StringComparison.Ordinal
                )
            : Connections[tenantId] + ";Default Timeout=29";

    /// <summary>A connection string that reaches no database.</summary>
    public string Unreachable() =>
        server
            ? TestServer.ConnectionString(
                TestServer.NewDatabase("missing"),
                pooling: false
            )
            : "Data Source="
                + Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".db")
                + ";Mode=ReadWrite;Pooling=False";

    public void Use(DbContextOptionsBuilder options, string connection)
    {
        if (server)
        {
            TestServer.UseConnection(options, connection);
        }
        else
        {
            options.UseSqlite(connection);
        }
    }

    /// <summary>A host with the catalog, not started.</summary>
    public IHost Build(
        Action<TenantCatalogOptions<AccountDb>>? configure = null,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Logging.SetMinimumLevel(LogLevel.Trace);
        IServiceCollection services = builder.Services;
        services.AddSingleton<ILoggerProvider>(_ => new LogSink(Logs));
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton(Protector);
        services.AddDbContextFactory<AccountDb>(options =>
        {
            Use(options, AccountConnection);
            options.AddInterceptors(Account);
        });
        services.ConfigureDbContext<TenantDb>(options =>
            options.AddInterceptors(Tenants)
        );
        before?.Invoke(services);
        services.AddTasselliTenantDatabases<AccountDb, TenantDb>(
            Use,
            configure
        );
        after?.Invoke(services);
        IHost host = builder.Build();
        _hosts.Add(host);
        return host;
    }

    public async Task<IHost> StartAsync(
        Action<TenantCatalogOptions<AccountDb>>? configure = null,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null
    )
    {
        IHost host = Build(configure, before, after);
        await host.StartAsync();
        _started.Add(host);
        return host;
    }

    public async ValueTask DisposeAsync()
    {
        Account.Before = null;
        Tenants.Before = null;
        foreach (IHost host in _started)
        {
            await host.StopAsync();
        }
        _hosts.ForEach(host => host.Dispose());
        foreach (string connection in _databases)
        {
            await using var database = new BareAccountDb(
                Options<BareAccountDb>(connection)
            );
            await database.Database.EnsureDeletedAsync();
        }
    }

    public DbContextOptions<T> Options<T>(string connection)
        where T : DbContext
    {
        var options = new DbContextOptionsBuilder<T>();
        Use(options, connection);
        return options.Options;
    }

    /// <summary>The connection of a database that does not exist yet; the fixture deletes it.</summary>
    public string NewConnection(string name)
    {
        string connection = server
            ? TestServer.ConnectionString(
                TestServer.NewDatabase("catalog_" + name),
                pooling: false
            ) + ServerName
            : "Data Source="
                + Path.Combine(
                    Path.GetTempPath(),
                    $"tasselli-catalog-{name}-{Guid.NewGuid():N}.db"
                )
                + ";Pooling=False";
        _databases.Add(connection);
        return connection;
    }
}

// Runs before a connection opens, and counts the attempts.
internal sealed class ConnectionGate : DbConnectionInterceptor
{
    private int _opened;

    public int Opened => Volatile.Read(ref _opened);

    public Func<string, CancellationToken, Task>? Before { get; set; }

    public override async ValueTask<InterceptionResult> ConnectionOpeningAsync(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        Interlocked.Increment(ref _opened);
        if (Before is { } before)
        {
            await before(connection.ConnectionString, cancellationToken);
        }
        return result;
    }
}

internal sealed record LogLine(string Category, LogLevel Level, string Text);

internal sealed class LogSink(ConcurrentQueue<LogLine> lines) : ILoggerProvider
{
    public ILogger CreateLogger(string categoryName) =>
        new Sink(categoryName, lines);

    public void Dispose() { }

    private sealed class Sink(string category, ConcurrentQueue<LogLine> lines)
        : ILogger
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
            lines.Enqueue(
                new(category, logLevel, formatter(state, exception) + exception)
            );
    }
}

internal static class CatalogHostExtensions
{
    public static ITenantScope Scope(this IHost host) =>
        host.Services.GetRequiredService<ITenantScope>();

    public static ITenantDatabaseRouter Router(this IHost host) =>
        host.Services.GetRequiredService<ITenantDatabaseRouter>();

    public static TenantCatalog Catalog(this IHost host) =>
        host.Services.GetRequiredService<TenantCatalog>();

    public static IDbContextFactory<TenantDb> Databases(this IHost host) =>
        host.Services.GetRequiredService<IDbContextFactory<TenantDb>>();

    /// <summary>The note a context finds: the id of the tenant whose database it is.</summary>
    public static async Task<string> OwnerAsync(this DbContext context) =>
        await context.Set<Note>().Select(note => note.Text).SingleAsync();

    /// <summary>The tenant whose database the ambient factory opens inside a tenant.</summary>
    public static async Task<string> OwnerInAsync(
        this IHost host,
        string tenantId
    )
    {
        string owner = "";
        await host.Scope()
            .RunAsync(
                tenantId,
                async cancellationToken =>
                {
                    await using TenantDb database = await host.Databases()
                        .CreateDbContextAsync(cancellationToken);
                    owner = await database.OwnerAsync();
                },
                CancellationToken.None
            );
        return owner;
    }

    public static async Task<short[]> IndexesAsync(
        this ITenantDatabaseRouter router
    )
    {
        var indexes = new List<short>();
        await foreach (
            TenantDatabase database in router.AllAsync(CancellationToken.None)
        )
        {
            indexes.Add(database.Index);
        }
        return [.. indexes];
    }
}
