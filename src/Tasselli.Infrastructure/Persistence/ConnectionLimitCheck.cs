using System.Collections.Concurrent;
using System.Data.Common;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Persistence;

// Runs in the background, once unless Interval is set: a slow or unreachable
// database neither delays nor stops the start.
internal sealed partial class ConnectionLimitCheck(
    IServiceScopeFactory scopes,
    IEnumerable<ConnectionLimitTarget> targets,
    IOptions<ConnectionLimitOptions> options,
    TimeProvider clock,
    ILogger<ConnectionLimitCheck> logger
) : BackgroundService
{
    private const string PostgreSql = "Npgsql.EntityFrameworkCore.PostgreSQL";
    private const int Parallelism = 4;
    private const int LimitAttempts = 3;

    // For one context, for all of them, and for one reading of a limit. They
    // apply only when the tenant databases are on.
    internal static readonly TimeSpan OpenTimeout = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan WalkTimeout = TimeSpan.FromMinutes(1);
    internal static readonly TimeSpan LimitTimeout = TimeSpan.FromSeconds(15);

    // What the check before this one logged, and what this one logs.
    private HashSet<object> _previous = [];
    private HashSet<object> _current = [];

    // The work that has not ended, also when its deadline left it behind.
    private readonly ConcurrentDictionary<object, byte> _running = new();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (true)
            {
                try
                {
                    await CheckAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception error)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    LogFailure("database", error.GetType().Name);
                }
                if (options.Value.Interval is not { } interval)
                {
                    return;
                }
                await Task.Delay(interval, clock, stoppingToken)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested) { }
    }

    internal async Task CheckAsync(CancellationToken cancellationToken)
    {
        (_previous, _current) = (_current, _previous);
        _current.Clear();
        // One pool for each distinct connection string, summed by server.
        var servers = new Dictionary<string, Server>(
            StringComparer.OrdinalIgnoreCase
        );
        bool tenants = options.Value.TenantDatabases;
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            using var budget = new CancellationTokenSource(
                Deadline(WalkTimeout),
                clock
            );
            using var walk = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                budget.Token
            );
            foreach (ConnectionLimitTarget target in targets)
            {
                ((string provider, Pool? pool), string? error) = await RunAsync(
                        target,
                        Deadline(OpenTimeout),
                        token =>
                            ReadAsync(
                                target.OpenAsync(scope.ServiceProvider, token),
                                tenant: false
                            ),
                        walk.Token
                    )
                    .ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                if (error is not null)
                {
                    LogFailure(target.Name, error);
                }
                else if (pool is not null)
                {
                    Add(servers, pool);
                }
                else if (IsNew((4, provider)))
                {
                    NoPool(logger, provider);
                }
            }
            if (tenants)
            {
                await AddTenantsAsync(
                        servers,
                        scope.ServiceProvider,
                        walk.Token,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            // Side by side, so that a few servers that hang do not hold up the
            // others. Without deadlines one at a time, as registered.
            await Parallel
                .ForEachAsync(
                    servers,
                    new ParallelOptions
                    {
                        MaxDegreeOfParallelism = tenants ? Parallelism : 1,
                        CancellationToken = cancellationToken,
                    },
                    async (server, _) =>
                        await CompareAsync(
                                server.Key,
                                server.Value,
                                cancellationToken
                            )
                            .ConfigureAwait(false)
                )
                .ConfigureAwait(false);
        }
    }

    private TimeSpan Deadline(TimeSpan timeout) =>
        options.Value.TenantDatabases ? timeout : Timeout.InfiniteTimeSpan;

    // Never throws: answers the type of the error. With tenant databases the
    // work runs on its own, so host code that ignores the token or blocks its
    // thread is left behind, and does not start again until that has ended.
    private async Task<(T? Value, string? Error)> RunAsync<T>(
        object key,
        TimeSpan timeout,
        Func<CancellationToken, Task<T>> work,
        CancellationToken cancellationToken
    )
    {
        using var budget = new CancellationTokenSource(timeout, clock);
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            budget.Token
        );
        CancellationToken token = attempt.Token;
        if (token.IsCancellationRequested || !_running.TryAdd(key, 0))
        {
            return (default, "timeout");
        }
        if (!options.Value.TenantDatabases)
        {
            return await WorkAsync().ConfigureAwait(false);
        }
        try
        {
            return await Task.Run(WorkAsync, CancellationToken.None)
                .WaitAsync(token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return (default, "timeout");
        }

        async Task<(T? Value, string? Error)> WorkAsync()
        {
            try
            {
                return (await work(token).ConfigureAwait(false), null);
            }
            catch (Exception error)
            {
                return (
                    default,
                    token.IsCancellationRequested
                        ? "timeout"
                        : error.GetType().Name
                );
            }
            finally
            {
                _running.TryRemove(key, out byte _);
            }
        }
    }

    // The typed builder of the provider knows its default and its aliases.
    // Null means no pool or no known size, as with SQLite or Pooling=false.
    internal static int? PoolLimit(DbConnection connection)
    {
        DbConnectionStringBuilder? builder = Builder(connection);
        if (
            builder is null
            || builder.TryGetValue("Pooling", out object? pooling)
                && pooling is false
        )
        {
            return null;
        }
        // Some builders answer text, or nothing when the string omits the size.
        return
            (
                builder.TryGetValue("Maximum Pool Size", out object? limit)
                || builder.TryGetValue("Max Pool Size", out limit)
            )
            && int.TryParse(
                Convert.ToString(limit, CultureInfo.InvariantCulture),
                CultureInfo.InvariantCulture,
                out int size
            )
            ? size
            : null;
    }

    private static DbConnectionStringBuilder? Builder(DbConnection connection)
    {
        DbConnectionStringBuilder? builder = DbProviderFactories
            .GetFactory(connection)
            ?.CreateConnectionStringBuilder();
        builder?.ConnectionString = connection.ConnectionString;
        return builder;
    }

    // The databases of the router, opened four at a time without a connection.
    private async Task AddTenantsAsync(
        Dictionary<string, Server> servers,
        IServiceProvider services,
        CancellationToken deadline,
        CancellationToken cancellationToken
    )
    {
        (
            (ITenantDatabaseRouter router, List<TenantDatabase> databases),
            string? failure
        ) = await RunAsync(
                nameof(ListAsync),
                Timeout.InfiniteTimeSpan,
                token => ListAsync(services, token),
                deadline
            )
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (failure is not null)
        {
            LogFailure("the tenant databases", failure);
            return;
        }
        // The check counts a role only when a feature of this host declares it.
        TenantDatabaseAccess[] roles =
        [
            .. services
                .GetServices<TenantDatabaseAccessRequirement>()
                .Select(requirement => requirement.Access)
                .Prepend(TenantDatabaseAccess.Application)
                .Distinct(),
        ];
        var opened = new ((string, Pool?), string?)[
            databases.Count * roles.Length
        ];
        await Parallel
            .ForEachAsync(
                Enumerable.Range(0, opened.Length),
                new ParallelOptions
                {
                    MaxDegreeOfParallelism = Parallelism,
                    CancellationToken = cancellationToken,
                },
                async (entry, _) =>
                {
                    TenantDatabase database = databases[entry / roles.Length];
                    TenantDatabaseAccess access = roles[entry % roles.Length];
                    opened[entry] = await RunAsync(
                            (database, access),
                            OpenTimeout,
                            token =>
                                ReadAsync(
                                    router
                                        .OpenAsync(database, access, token)
                                        .AsTask(),
                                    tenant: true
                                ),
                            deadline
                        )
                        .ConfigureAwait(false);
                }
            )
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        var failed = new HashSet<int>();
        var errors = new SortedSet<string>(StringComparer.Ordinal);
        var unpooled = new SortedDictionary<string, HashSet<int>>(
            StringComparer.Ordinal
        );
        for (int entry = 0; entry < opened.Length; entry++)
        {
            int database = entry / roles.Length;
            ((string provider, Pool? pool), string? error) = opened[entry];
            if (error is not null)
            {
                failed.Add(database);
                errors.Add(error);
            }
            else if (pool is not null)
            {
                Add(servers, pool, database);
            }
            else if (unpooled.TryGetValue(provider, out HashSet<int>? others))
            {
                others.Add(database);
            }
            else
            {
                unpooled.Add(provider, [database]);
            }
        }
        foreach ((string provider, HashSet<int> skipped) in unpooled)
        {
            if (IsNew((7, provider, skipped.Count, databases.Count)))
            {
                TenantsWithoutPool(
                    logger,
                    provider,
                    skipped.Count,
                    databases.Count
                );
            }
        }
        if (failed.Count > 0)
        {
            string types = string.Join(", ", errors);
            if (IsNew((6, failed.Count, databases.Count, types)))
            {
                TenantsLeftOut(logger, failed.Count, databases.Count, types);
            }
        }
    }

    private static async Task<(
        ITenantDatabaseRouter,
        List<TenantDatabase>
    )> ListAsync(IServiceProvider services, CancellationToken cancellationToken)
    {
        ITenantDatabaseRouter router =
            services.GetRequiredService<ITenantDatabaseRouter>();
        var databases = new List<TenantDatabase>();
        await foreach (
            TenantDatabase database in router
                .AllAsync(cancellationToken)
                .ConfigureAwait(false)
        )
        {
            databases.Add(database);
        }
        return (router, databases);
    }

    private static async Task<(string Provider, Pool? Pool)> ReadAsync(
        Task<DbContext> opening,
        bool tenant
    )
    {
        DbContext context = await opening.ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            return Read(context, tenant);
        }
    }

    private static (string Provider, Pool? Pool) Read(
        DbContext context,
        bool tenant
    )
    {
        string provider = context.Database.ProviderName ?? "unknown";
        if (!context.Database.IsRelational())
        {
            return (provider, null);
        }
        DbConnection connection = context.Database.GetDbConnection();
        if (PoolLimit(connection) is not { } limit)
        {
            return (provider, null);
        }
        // Npgsql names no data source for a list of hosts.
        string name = connection.DataSource;
        if (name.Length == 0)
        {
            object? hosts = null;
            Builder(connection)?.TryGetValue("Host", out hosts);
            name = hosts is string { Length: > 0 } list ? list : provider;
        }
        return (
            provider,
            new Pool(
                provider,
                name,
                connection.ConnectionString,
                limit,
                context.GetService<IDbContextOptions>(),
                tenant ? Routed(context, connection) : null
            )
        );
    }

    // A router can set the connection string on the context it opens, or on its
    // connection, where the options do not show it. The connection is right, but
    // hides the password once it was open; EF keeps it, but does not see a string
    // set on the connection.
    private static string Routed(DbContext context, DbConnection connection)
    {
        string own = connection.ConnectionString;
        return
            context.Database.GetConnectionString() is { } known
            && Named(known) is { } options
            && Named(own) is { } actual
            && options.EquivalentTo(actual)
            ? known
            : own;

        DbConnectionStringBuilder? Named(string text)
        {
            DbConnectionStringBuilder? builder = Builder(connection);
            builder?.ConnectionString = text;
            builder?.Remove("Password");
            return builder;
        }
    }

    private static void Add(
        Dictionary<string, Server> servers,
        Pool pool,
        int? tenant = null
    )
    {
        if (!servers.TryGetValue(pool.Server, out Server? server))
        {
            server = new Server(pool.Provider);
            servers.Add(pool.Server, server);
        }
        bool added = server.Pools.TryAdd(pool.ConnectionString, pool.Limit);
        bool another = tenant is { } database && server.Databases.Add(database);
        if (
            server.Sources.Count == 0
            || added && another && server.Sources.Count < LimitAttempts
        )
        {
            server.Sources.Add(pool);
        }
    }

    private async Task CompareAsync(
        string name,
        Server server,
        CancellationToken cancellationToken
    )
    {
        ConnectionLimitOptions value = options.Value;
        int limit;
        if (value.ServerConnectionLimit is { } configured)
        {
            limit = configured;
        }
        else if (server.Provider == PostgreSql)
        {
            (limit, string? error) = await ReadLimitAsync(
                    server,
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (error is not null)
            {
                LogFailure(name, error);
                return;
            }
        }
        else
        {
            if (IsNew((3, name)))
            {
                UnknownLimit(logger, name);
            }
            return;
        }
        long pools = server.Pools.Values.Sum(pool => (long)pool);
        long needed = pools * value.Instances + value.ReservedConnections;
        int databases = server.Databases.Count;
        if (needed <= limit || !IsNew((1, name, needed, limit, databases)))
        {
            return;
        }
        if (databases == 0)
        {
            Exceeded(
                logger,
                needed,
                name,
                value.Instances,
                pools,
                value.ReservedConnections,
                limit
            );
        }
        else
        {
            TenantsExceeded(
                logger,
                databases,
                name,
                needed,
                value.Instances,
                pools,
                value.ReservedConnections,
                limit
            );
        }
    }

    // One tenant database that is gone does not hide the limit of its server.
    private async Task<(int Limit, string? Error)> ReadLimitAsync(
        Server server,
        CancellationToken cancellationToken
    )
    {
        for (int source = 0; ; source++)
        {
            Pool pool = server.Sources[source];
            (int limit, string? error) = await RunAsync(
                    pool.ConnectionString,
                    Deadline(LimitTimeout),
                    token => ReadLimitAsync(pool, token),
                    cancellationToken
                )
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (error is null || source + 1 == server.Sources.Count)
            {
                return (limit, error);
            }
        }
    }

    private async Task<int> ReadLimitAsync(
        Pool source,
        CancellationToken cancellationToken
    )
    {
        var builder = new DbContextOptionsBuilder<ServerSettingsContext>();
        ((IDbContextOptionsBuilderInfrastructure)builder).AddOrUpdateExtension(
            RelationalOptionsExtension.Extract(source.Options)
        );
        builder.UseApplicationServiceProvider(
            source
                .Options.FindExtension<CoreOptionsExtension>()
                ?.ApplicationServiceProvider
        );
        if (options.Value.TenantDatabases)
        {
            // EF logs the database, and the user of a refused login.
            builder.UseLoggerFactory(NullLoggerFactory.Instance);
        }
        var context = new ServerSettingsContext(builder.Options);
        await using (context.ConfigureAwait(false))
        {
            if (
                source.Routed is { } routed
                && routed != context.Database.GetConnectionString()
            )
            {
                context.Database.SetConnectionString(routed);
            }
            // Ordinary accounts cannot use the reserved connections;
            // reserved_connections exists since PostgreSQL 16.
            Dictionary<string, string> settings = await context
                .Settings.Where(row =>
                    row.Name == "max_connections"
                    || row.Name == "superuser_reserved_connections"
                    || row.Name == "reserved_connections"
                )
                .ToDictionaryAsync(
                    row => row.Name,
                    row => row.Setting,
                    cancellationToken
                )
                .ConfigureAwait(false);
            return int.Parse(
                    settings["max_connections"],
                    CultureInfo.InvariantCulture
                )
                - Number("superuser_reserved_connections")
                - Number("reserved_connections");

            int Number(string name) =>
                settings.TryGetValue(name, out string? text)
                    ? int.Parse(text, CultureInfo.InvariantCulture)
                    : 0;
        }
    }

    private void LogFailure(string target, string errorType)
    {
        if (IsNew((2, target, errorType)))
        {
            Failed(logger, target, errorType);
        }
    }

    // True unless the check before this one logged the same. Two equal notices
    // of one check are both logged.
    private bool IsNew(object notice)
    {
        lock (_current)
        {
            _current.Add(notice);
        }
        return !_previous.Contains(notice);
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "The connection pools can need {Needed} connections on {Server} ({Instances} instances x {Pools} per instance, plus {Reserved} reserved), and the server accepts {Limit}. Lower the maximum pool size in the connection string or raise the limit of the server."
    )]
    private static partial void Exceeded(
        ILogger logger,
        long needed,
        string server,
        int instances,
        long pools,
        int reserved,
        int limit
    );

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Warning,
        Message = "The connection limit of {Target} could not be checked ({ErrorType})."
    )]
    private static partial void Failed(
        ILogger logger,
        string target,
        string errorType
    );

    [LoggerMessage(
        EventId = 3,
        Level = LogLevel.Warning,
        Message = "The connection limit of {Server} is unknown; set ServerConnectionLimit to check it."
    )]
    private static partial void UnknownLimit(ILogger logger, string server);

    [LoggerMessage(
        EventId = 4,
        Level = LogLevel.Information,
        Message = "The connection limit check skips a {Provider} context: it has no connection pool, or its connection string does not state the maximum pool size."
    )]
    private static partial void NoPool(ILogger logger, string provider);

    [LoggerMessage(
        EventId = 5,
        Level = LogLevel.Warning,
        Message = "The connection pools of {Databases} tenant databases and of the other contexts on {Server} can need {Needed} connections when all are full ({Instances} instances x {Pools} per instance, plus {Reserved} reserved), and the server accepts {Limit}. Set a smaller maximum pool size in the connection string of each tenant, or put a connection pooler in front of the server and set ServerConnectionLimit to the connections it accepts."
    )]
    private static partial void TenantsExceeded(
        ILogger logger,
        int databases,
        string server,
        long needed,
        int instances,
        long pools,
        int reserved,
        int limit
    );

    [LoggerMessage(
        EventId = 6,
        Level = LogLevel.Warning,
        Message = "The connection limit check leaves out pools of {Failed} of {Databases} tenant databases, because the router did not open them ({ErrorTypes})."
    )]
    private static partial void TenantsLeftOut(
        ILogger logger,
        int failed,
        int databases,
        string errorTypes
    );

    [LoggerMessage(
        EventId = 7,
        Level = LogLevel.Information,
        Message = "The connection limit check skips {Provider} contexts of {Skipped} of {Databases} tenant databases: they have no connection pool, or their connection string does not state the maximum pool size."
    )]
    private static partial void TenantsWithoutPool(
        ILogger logger,
        string provider,
        int skipped,
        int databases
    );

    private sealed class Server(string provider)
    {
        public string Provider { get; } = provider;

        // The largest size of each pool, by connection string.
        public Dictionary<string, int> Pools { get; } =
            new(StringComparer.Ordinal);

        // The tenant databases here, by their position in the list.
        public HashSet<int> Databases { get; } = [];

        // The pools to read the limit through, tried in this order.
        public List<Pool> Sources { get; } = [];
    }

    // Holds connection strings: never log it. Routed is the one the router chose.
    private sealed record Pool(
        string Provider,
        string Server,
        string ConnectionString,
        int Limit,
        IDbContextOptions Options,
        string? Routed
    );
}

// pg_catalog.pg_settings, read through EF with the host's own connection
// settings. Any account may read it.
internal sealed class ServerSettingsContext(
    DbContextOptions<ServerSettingsContext> options
) : DbContext(options)
{
    public DbSet<ServerSetting> Settings => Set<ServerSetting>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<ServerSetting>(entity =>
        {
            entity.HasNoKey().ToView("pg_settings", "pg_catalog");
            entity.Property(row => row.Name).HasColumnName("name");
            entity.Property(row => row.Setting).HasColumnName("setting");
        });
    }
}

internal sealed class ServerSetting
{
    public required string Name { get; init; }

    public required string Setting { get; init; }
}
