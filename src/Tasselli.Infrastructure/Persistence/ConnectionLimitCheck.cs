using System.Data.Common;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Infrastructure.Persistence;

// Runs once in the background: a slow or unreachable database neither delays
// nor stops the start.
internal sealed partial class ConnectionLimitCheck(
    IServiceScopeFactory scopes,
    IEnumerable<ConnectionLimitTarget> targets,
    IOptions<ConnectionLimitOptions> options,
    ILogger<ConnectionLimitCheck> logger
) : BackgroundService
{
    private const string PostgreSql = "Npgsql.EntityFrameworkCore.PostgreSQL";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await CheckAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested) { }
        catch (Exception error)
        {
            Failed(logger, "database", error.GetType().Name);
        }
    }

    internal async Task CheckAsync(CancellationToken cancellationToken)
    {
        // One pool for each distinct connection string, summed by server.
        var servers = new Dictionary<string, Server>(StringComparer.Ordinal);
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            foreach (ConnectionLimitTarget target in targets)
            {
                try
                {
                    DbContext context = await target
                        .OpenAsync(scope.ServiceProvider, cancellationToken)
                        .ConfigureAwait(false);
                    await using (context.ConfigureAwait(false))
                    {
                        Add(servers, context);
                    }
                }
                catch (Exception error)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    Failed(logger, target.Name, error.GetType().Name);
                }
            }
            foreach ((string name, Server server) in servers)
            {
                try
                {
                    await CompareAsync(name, server, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (Exception error)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    Failed(logger, name, error.GetType().Name);
                }
            }
        }
    }

    // The typed builder of the provider knows its default and its aliases.
    // Null means no pool or no known size, as with SQLite or Pooling=false.
    internal static int? PoolLimit(DbConnection connection)
    {
        DbConnectionStringBuilder? builder = DbProviderFactories
            .GetFactory(connection)
            ?.CreateConnectionStringBuilder();
        if (builder is null)
        {
            return null;
        }
        builder.ConnectionString = connection.ConnectionString;
        if (
            builder.TryGetValue("Pooling", out object? pooling)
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

    private void Add(Dictionary<string, Server> servers, DbContext context)
    {
        string provider = context.Database.ProviderName ?? "unknown";
        if (!context.Database.IsRelational())
        {
            NoPool(logger, provider);
            return;
        }
        DbConnection connection = context.Database.GetDbConnection();
        if (PoolLimit(connection) is not { } limit)
        {
            NoPool(logger, provider);
            return;
        }
        // Npgsql names no data source for a list of hosts.
        string name = connection.DataSource;
        if (name.Length == 0)
        {
            name = new DbConnectionStringBuilder
            {
                ConnectionString = connection.ConnectionString,
            }.TryGetValue("Host", out object? hosts)
                ? (string)hosts
                : provider;
        }
        if (!servers.TryGetValue(name, out Server? server))
        {
            server = new Server(
                provider,
                context.GetService<IDbContextOptions>()
            );
            servers.Add(name, server);
        }
        server.Pools[connection.ConnectionString] = limit;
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
            limit = await ReadLimitAsync(server.Options, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            UnknownLimit(logger, name);
            return;
        }
        long pools = server.Pools.Values.Sum(pool => (long)pool);
        long needed = pools * value.Instances + value.ReservedConnections;
        if (needed > limit)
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
    }

    private static async Task<int> ReadLimitAsync(
        IDbContextOptions host,
        CancellationToken cancellationToken
    )
    {
        var builder = new DbContextOptionsBuilder<ServerSettingsContext>();
        ((IDbContextOptionsBuilderInfrastructure)builder).AddOrUpdateExtension(
            RelationalOptionsExtension.Extract(host)
        );
        builder.UseApplicationServiceProvider(
            host.FindExtension<CoreOptionsExtension>()?.ApplicationServiceProvider
        );
        var context = new ServerSettingsContext(builder.Options);
        await using (context.ConfigureAwait(false))
        {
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

    private sealed record Server(string Provider, IDbContextOptions Options)
    {
        public Dictionary<string, int> Pools { get; } =
            new(StringComparer.Ordinal);
    }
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
