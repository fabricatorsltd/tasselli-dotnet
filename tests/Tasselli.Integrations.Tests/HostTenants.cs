using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Tasselli.Infrastructure.Idempotency;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

internal sealed class HostTenantRow
{
    public required string Id { get; init; }
    public short DatabaseIndex { get; set; }
    public bool Ready { get; set; } = true;
    public bool Enabled { get; set; } = true;
}

// The account database of a host with a list of its own.
internal sealed class ControlDb(DbContextOptions<ControlDb> options)
    : DbContext(options)
{
    public DbSet<HostTenantRow> Tenants => Set<HostTenantRow>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<HostTenantRow>(row =>
        {
            row.ToTable("host_tenants");
            row.Property(item => item.Id).HasMaxLength(128);
        });
        modelBuilder.ApplyConfiguration(new MailTemplateConfiguration());
        HostTenantModel.Apply(modelBuilder);
    }
}

// The context the host opens for the work of Tasselli. It owns the lease that
// came with its connection and gives it back at the end.
internal sealed class WorkerDb(
    DbContextOptions<WorkerDb> options,
    IAsyncDisposable? lease = null,
    string? tenant = null
) : DbContext(options)
{
    public string? Tenant { get; } = tenant;

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        if (lease is not null)
        {
            await lease.DisposeAsync();
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        HostTenantModel.Apply(modelBuilder);
}

// The context the host opens for its own requests, on the same database.
internal sealed class SessionDb(
    DbContextOptions<SessionDb> options,
    string tenant
) : DbContext(options)
{
    public string Tenant { get; } = tenant;

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        HostTenantModel.Apply(modelBuilder);
}

internal static class HostTenantModel
{
    public static void Apply(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
        modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration());
        modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration());
        modelBuilder.ApplyConfiguration(new MailPreviewConfiguration());
        modelBuilder.ApplyTasselliIdempotency();
        modelBuilder.ApplyTasselliNotifications();
        modelBuilder.Entity<OutboxNote>().ToTable("outbox_notes");
    }
}

// The host refuses a database while it changes its tables.
internal sealed class DatabaseBusyException()
    : Exception("Host=secret-host is being changed.");

// The connections of one tenant database, and how many are out.
internal sealed class HostTenantPool(string connectionString)
{
    private int _rented;

    public string ConnectionString { get; } = connectionString;

    public bool Busy { get; set; }

    public int Rented => Volatile.Read(ref _rented);

    public async Task<Lease> RentAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _rented);
#pragma warning disable CA2000 // The lease disposes its connection.
        var lease = new Lease(this, HostTenants.Connect(ConnectionString));
#pragma warning restore CA2000
        try
        {
            await lease.Connection.OpenAsync(cancellationToken);
            return lease;
        }
        catch
        {
            await lease.DisposeAsync();
            throw;
        }
    }

    public sealed class Lease(HostTenantPool pool, DbConnection connection)
        : IAsyncDisposable
    {
        private int _disposed;

        public DbConnection Connection { get; } = connection;

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                await Connection.DisposeAsync();
                Interlocked.Decrement(ref pool._rented);
            }
        }
    }
}

// A host that keeps its tenants in its own table and opens its own contexts:
// it has a pool for each tenant, a lease on each context, a refusal, and two
// context types on one database.
internal sealed class HostTenants : IAsyncDisposable
{
    private readonly List<string> _paths = [];
    private readonly List<IHost> _hosts = [];
    private readonly List<IHost> _started = [];
    private readonly string _control;

    public bool Server { get; }

    public TestClock Clock { get; } = new();

    public ConcurrentDictionary<string, HostTenantPool> Pools { get; } = new();

    // Every opening the router asked for.
    public ConcurrentQueue<(
        string Tenant,
        TenantDatabaseAccess Access,
        string? Scope
    )> Openings { get; } = [];

    public ConcurrentQueue<string> Logs { get; } = [];

    // Runs before the list is read.
    public Func<CancellationToken, Task>? Reading { get; set; }

    // Answers in place of the table.
    public Func<IReadOnlyList<TenantDatabaseEntry>?>? Listed { get; set; }

    // Answers in place of the adapter.
    public Func<TenantDatabaseEntry, DbContext?>? Opens { get; set; }

    // Answers in place of the contexts.
    public Func<DbContext, string?>? Names { get; set; }

    public Func<string, string?> ScopeMap { get; set; } = scope => scope;

    public Func<string?>? RunningTenant { get; set; }

    public int Reads => Volatile.Read(ref _reads);

    private int _reads;

    private HostTenants(bool server)
    {
        Server = server;
        _control = NewDatabase();
    }

    public static async Task<HostTenants> CreateAsync(
        bool server,
        params string[] tenants
    )
    {
        var fixture = new HostTenants(server);
        await using (ControlDb control = fixture.Control())
        {
            await control.Database.EnsureCreatedAsync();
        }
        foreach (string tenant in tenants)
        {
            await fixture.AddAsync(tenant);
        }
        return fixture;
    }

    public async Task AddAsync(string tenant)
    {
        Pools[tenant] = new(NewDatabase());
        await using (SessionDb session = Session(tenant))
        {
            await session.Database.EnsureCreatedAsync();
        }
        await using ControlDb control = Control();
        control.Add(
            new HostTenantRow
            {
                Id = tenant,
                DatabaseIndex = (short)Pools.Count,
            }
        );
        await control.SaveChangesAsync();
    }

    public async Task ChangeAsync(string tenant, Action<HostTenantRow> change)
    {
        await using ControlDb control = Control();
        change(await control.Tenants.SingleAsync(row => row.Id == tenant));
        await control.SaveChangesAsync();
    }

    public ControlDb Control()
    {
        var builder = new DbContextOptionsBuilder<ControlDb>();
        Use(builder, _control);
        return new(builder.Options);
    }

    // As a request of the host opens it: Tasselli has no part in it.
    public SessionDb Session(string tenant, params IInterceptor[] interceptors)
    {
        var builder = new DbContextOptionsBuilder<SessionDb>();
        Use(builder, Pools[tenant].ConnectionString);
        builder.AddInterceptors(interceptors);
        return new(builder.Options, tenant);
    }

    public WorkerDb Worker(string tenant)
    {
        var builder = new DbContextOptionsBuilder<WorkerDb>();
        Use(builder, Pools[tenant].ConnectionString);
        return new(builder.Options, tenant: tenant);
    }

    public IHost Build(
        Action<TenantDatabaseSourceOptions<ControlDb>>? configure = null,
        Action<IServiceCollection>? after = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            null
        );
        builder.ConfigureContainer(
            new DefaultServiceProviderFactory(
                new() { ValidateScopes = true, ValidateOnBuild = true }
            )
        );
        builder.Services.AddSingleton<ILoggerProvider>(_ => new Lines(Logs));
        builder.Services.AddSingleton<TimeProvider>(Clock);
        builder.Services.AddSingleton(this);
        builder.Services.AddDbContextFactory<ControlDb>(options =>
            Use(options, _control)
        );
        builder.Services.AddTasselliTenantDatabaseSource<
            ControlDb,
            HostTenantDirectory
        >(configure);
        after?.Invoke(builder.Services);
        IHost host = builder.Build();
        _hosts.Add(host);
        return host;
    }

    public async Task<IHost> StartAsync(
        Action<TenantDatabaseSourceOptions<ControlDb>>? configure = null,
        Action<IServiceCollection>? after = null
    )
    {
        IHost host = Build(configure, after);
        await host.StartAsync();
        _started.Add(host);
        return host;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (IHost host in _started)
        {
            await host.StopAsync();
        }
        foreach (IHost host in _hosts)
        {
            host.Dispose();
        }
        if (Server)
        {
            await using ControlDb control = Control();
            await control.Database.EnsureDeletedAsync();
            foreach (string tenant in Pools.Keys)
            {
                await using SessionDb session = Session(tenant);
                await session.Database.EnsureDeletedAsync();
            }
        }
        foreach (string path in _paths.Where(File.Exists))
        {
            File.Delete(path);
        }
    }

    public static DbConnection Connect(string connectionString) =>
        connectionString.StartsWith("Data Source=/", StringComparison.Ordinal)
            ? new SqliteConnection(connectionString)
        : TestServer.UsesSqlServer ? new SqlConnection(connectionString)
        : new NpgsqlConnection(connectionString);

    public void CountRead() => Interlocked.Increment(ref _reads);

    private string NewDatabase()
    {
        if (Server)
        {
            return TestServer.ConnectionString(
                TestServer.NewDatabase("hostdb")
            );
        }
        string path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-host-tenants-" + Guid.NewGuid().ToString("N") + ".db"
        );
        _paths.Add(path);
        return "Data Source=" + path + ";Pooling=False;Default Timeout=30";
    }

    private void Use(DbContextOptionsBuilder builder, string connection)
    {
        if (Server)
        {
            TestServer.UseConnection(builder, connection);
        }
        else
        {
            builder.UseSqlite(connection);
        }
    }

    private sealed class Lines(ConcurrentQueue<string> lines)
        : ILoggerProvider,
            ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => lines.Enqueue(formatter(state, exception) + exception);

        public void Dispose() { }
    }
}

// The adapter that a host writes.
internal sealed class HostTenantDirectory(
    IDbContextFactory<ControlDb> factory,
    HostTenants tenants
) : ITenantDatabaseSource
{
    public async ValueTask<IReadOnlyList<TenantDatabaseEntry>> ListAsync(
        CancellationToken cancellationToken
    )
    {
        tenants.CountRead();
        if (tenants.Reading is { } reading)
        {
            await reading(cancellationToken);
        }
        if (tenants.Listed is { } listed)
        {
            return listed()!;
        }
        await using ControlDb control = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await control
            .Tenants.Where(row => row.Ready)
            .Select(row => new TenantDatabaseEntry(row.Id, row.DatabaseIndex)
            {
                Suspended = !row.Enabled,
            })
            .ToListAsync(cancellationToken);
    }

    public async ValueTask<DbContext> OpenAsync(
        TenantDatabaseEntry tenant,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        tenants.Openings.Enqueue(
            (tenant.TenantId, access, tenants.RunningTenant?.Invoke())
        );
        if (tenants.Opens is { } opens)
        {
            return opens(tenant)!;
        }
        HostTenantPool pool = tenants.Pools[tenant.TenantId];
#pragma warning disable CA2000 // The context gives the lease back.
        HostTenantPool.Lease lease = await pool.RentAsync(cancellationToken);
#pragma warning restore CA2000
        try
        {
            if (pool.Busy)
            {
                throw new DatabaseBusyException();
            }
            var builder = new DbContextOptionsBuilder<WorkerDb>();
            _ = lease.Connection switch
            {
                SqliteConnection sqlite => builder.UseSqlite(sqlite),
                SqlConnection server => builder.UseSqlServer(server),
                _ => builder.UseNpgsql(lease.Connection),
            };
            return new WorkerDb(builder.Options, lease);
        }
        catch
        {
            await lease.DisposeAsync();
            throw;
        }
    }

    public string? TenantOf(DbContext context) =>
        tenants.Names is { } names ? names(context) : Named(context);

    public string? TenantOfScope(string scope) => tenants.ScopeMap(scope);

    private static string? Named(DbContext context) =>
        context switch
        {
            SessionDb session => session.Tenant,
            WorkerDb worker => worker.Tenant,
            _ => null,
        };
}
