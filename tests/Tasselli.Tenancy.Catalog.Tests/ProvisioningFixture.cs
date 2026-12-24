using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// Provisioning processes over one catalog. The databases of the tenants are in
// CatalogFixture.Connections, which a process that starts later finds again.
internal sealed class ProvisioningFixture : IAsyncDisposable
{
    public CatalogFixture Catalog { get; private init; } = null!;

    public static async Task<ProvisioningFixture> CreateAsync(
        bool server = false
    )
    {
        return new() { Catalog = await CatalogFixture.CreateAsync(server) };
    }

    /// <summary>A provisioning process, not started, as a command line tool uses it.</summary>
    public ProvisioningProcess Process(
        Action<TestDatabases>? databases = null,
        Action<TenantProvisioningOptions>? configure = null,
        Action<IServiceCollection>? services = null,
        TenantLeaseTimes? times = null,
        Action<TenantCatalogOptions<AccountDb>>? options = null
    )
    {
        var own = new TestDatabases(Catalog);
        databases?.Invoke(own);
        var gate = new ProcessGate();
        IHost host = Catalog.Build(
            options,
            before: items =>
                items.ConfigureDbContext<AccountDb>(builder =>
                    builder.AddInterceptors(gate)
                ),
            after: items =>
            {
                items.AddSingleton(own);
                // The renewals follow the real time, the lease the clock.
                items.AddSingleton(times ?? TenantLeaseTimes.Default);
                items.AddTasselliTenantProvisioning<
                    AccountDb,
                    TenantDb,
                    TestDatabaseHost
                >(configure);
                services?.Invoke(items);
            }
        );
        return new(host, own, gate);
    }

    public async Task<TenantDatabaseRecord> RowAsync(string tenantId)
    {
        await using AccountDb account = Catalog.PlainAccount();
        // SQL Server compares the tenant id without its case.
        string hash = TenantIdHashes.Of(tenantId);
        return await account
            .Set<TenantDatabaseRecord>()
            .SingleAsync(row => row.TenantIdHash == hash);
    }

    public async Task<int> CountAsync<T>()
        where T : class
    {
        await using AccountDb account = Catalog.PlainAccount();
        return await account.Set<T>().CountAsync();
    }

    /// <summary>The identity row of a database; null when it has none.</summary>
    public async Task<TenantIdentityRecord?> IdentityAsync(string tenantId)
    {
        await using TenantDb tenant = Catalog.PlainTenant(tenantId);
        return await tenant
            .Set<TenantIdentityRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync();
    }

    /// <summary>A database with the data of a tenant and without an identity table, from before the catalog.</summary>
    public async Task AddLegacyAsync(string tenantId)
    {
        string connection = Catalog.NewConnection("legacy");
        Catalog.Connections[tenantId] = connection;
        await using var database = new LegacyTenantDb(
            Catalog.Options<LegacyTenantDb>(connection)
        );
        await database.Database.EnsureCreatedAsync();
        database.Add(new Note { Text = tenantId });
        await database.SaveChangesAsync();
    }

    /// <summary>The connections of a database as the host would give them.</summary>
    public TenantConnections ConnectionsOf(string tenantId) =>
        new(Catalog.Connections[tenantId], null, null);

    public ValueTask DisposeAsync() => Catalog.DisposeAsync();
}

internal sealed class ProvisioningProcess(
    IHost host,
    TestDatabases databases,
    ProcessGate gate
)
{
    public IHost Host { get; } = host;

    public TestDatabases Databases { get; } = databases;

    public ProcessGate Gate { get; } = gate;

    public ITenantProvisioning Provisioning { get; } =
        host.Services.GetRequiredService<ITenantProvisioning>();

    public Task<TenantProvisioningResult> CreateAsync(
        string tenantId,
        TenantStart start = TenantStart.Active,
        CancellationToken cancellationToken = default
    ) => Provisioning.CreateAsync(tenantId, start, cancellationToken);

    public Task<TenantProvisioningResult> AdoptAsync(
        string tenantId,
        short index,
        TenantConnections connections,
        TenantStart start = TenantStart.Active
    ) =>
        Provisioning.AdoptAsync(
            tenantId,
            index,
            connections,
            start,
            CancellationToken.None
        );
}

// What the host's code does: hooks before and after each method, and the calls.
internal sealed class TestDatabases(CatalogFixture catalog)
{
    public CatalogFixture Catalog { get; } = catalog;

    public ConcurrentQueue<string> Calls { get; } = new();

    /// <summary>Runs before a method: create, migrate or open.</summary>
    public Func<
        string,
        TenantTarget,
        CancellationToken,
        Task
    >? Before { get; set; }

    /// <summary>Runs after a method did its work.</summary>
    public Func<
        string,
        TenantTarget,
        CancellationToken,
        Task
    >? After { get; set; }

    /// <summary>Tenants whose database the host mistakes for the one of another.</summary>
    public Dictionary<string, string> Mistaken { get; } = [];

    /// <summary>The connections CreateAsync returns; by default the application only.</summary>
    public Func<string, TenantConnections> Connections { get; set; } =
        connection => new(connection, null, null);

    public Action<DbContextOptionsBuilder>? Owner { get; set; }

    public int Version { get; set; } = 1;

    public string ConnectionOf(string tenantId)
    {
        string key = Mistaken.GetValueOrDefault(tenantId, tenantId);
        lock (Catalog.Connections)
        {
            if (!Catalog.Connections.TryGetValue(key, out string? connection))
            {
                connection = Catalog.NewConnection("provisioned");
                Catalog.Connections[key] = connection;
            }
            return connection;
        }
    }

    public int Count(string call) => Calls.Count(item => item == call);
}

internal sealed class TestDatabaseHost(TestDatabases databases)
    : ITenantDatabaseHost<TenantDb>
{
    public Task<TenantConnections> CreateAsync(
        TenantTarget target,
        CancellationToken cancellationToken
    ) =>
        RunAsync(
            "create",
            target,
            async () =>
            {
                string connection = databases.ConnectionOf(target.TenantId);
                await using TenantDb database = Open(connection);
                IRelationalDatabaseCreator creator =
                    database.GetService<IRelationalDatabaseCreator>();
                if (!await creator.ExistsAsync(CancellationToken.None))
                {
                    await creator.CreateAsync(CancellationToken.None);
                }
                return databases.Connections(connection);
            },
            cancellationToken
        );

    public Task<int> MigrateAsync(
        TenantTarget target,
        CancellationToken cancellationToken
    ) =>
        RunAsync(
            "migrate",
            target,
            async () =>
            {
                string connection = databases.ConnectionOf(target.TenantId);
                await using TenantDb database = Open(connection);
                IRelationalDatabaseCreator creator =
                    database.GetService<IRelationalDatabaseCreator>();
                if (!await creator.HasTablesAsync(CancellationToken.None))
                {
                    await creator.CreateTablesAsync(CancellationToken.None);
                    database.Add(new Note { Text = target.TenantId });
                    await database.SaveChangesAsync(CancellationToken.None);
                }
                else if (!await HasIdentityAsync(database))
                {
                    await using var identity = new IdentityDb(
                        databases.Catalog.Options<IdentityDb>(connection)
                    );
                    await identity
                        .GetService<IRelationalDatabaseCreator>()
                        .CreateTablesAsync(CancellationToken.None);
                }
                return databases.Version;
            },
            cancellationToken
        );

    public Task<TenantDb> OpenAsOwnerAsync(
        TenantTarget target,
        CancellationToken cancellationToken
    ) =>
        RunAsync(
            "open",
            target,
            () =>
                Task.FromResult(Open(databases.ConnectionOf(target.TenantId))),
            cancellationToken
        );

    private async Task<T> RunAsync<T>(
        string call,
        TenantTarget target,
        Func<Task<T>> work,
        CancellationToken cancellationToken
    )
    {
        databases.Calls.Enqueue(call + ":" + target.TenantId);
        if (databases.Before is { } before)
        {
            await before(call, target, cancellationToken);
        }
        T result = await work();
        if (databases.After is { } after)
        {
            await after(call, target, cancellationToken);
        }
        return result;
    }

    private TenantDb Open(string connection)
    {
        var options = new DbContextOptionsBuilder<TenantDb>();
        databases.Catalog.Use(options, connection);
        databases.Owner?.Invoke(options);
        return new(options.Options);
    }

    private static async Task<bool> HasIdentityAsync(TenantDb database)
    {
        try
        {
            await database.Set<TenantIdentityRecord>().AnyAsync();
            return true;
        }
        catch (System.Data.Common.DbException)
        {
            return false;
        }
    }
}

// The database of a tenant before the host used the catalog.
internal sealed class LegacyTenantDb(DbContextOptions<LegacyTenantDb> options)
    : DbContext(options)
{
    public DbSet<Note> Notes => Set<Note>();
}

// The migration that adds the identity table to a database with data.
internal sealed class IdentityDb(DbContextOptions<IdentityDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliTenantIdentity();
}

internal static class ProvisioningExtensions
{
    /// <summary>An operation that is refused for this reason: the message names it and no tenant.</summary>
    public static async Task<TenantProvisioningException> RefusedAsync(
        this ITenantProvisioning provisioning,
        string reason,
        Func<ITenantProvisioning, Task> operation
    )
    {
        TenantProvisioningException error =
            await Assert.ThrowsAsync<TenantProvisioningException>(() =>
                operation(provisioning)
            );
        Assert.Equal(reason, error.Reason);
        Assert.StartsWith(
            "The tenant operation stopped: " + reason + ".",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Null(error.InnerException);
        return error;
    }
}

// The account database as one process reaches it. A process that died reaches
// it no more, so nothing it still runs changes the catalog.
internal sealed class ProcessGate
    : SaveChangesInterceptor,
        IDbConnectionInterceptor
{
    private volatile bool _dead;

    /// <summary>Runs before a write of a catalog row.</summary>
    public Func<TenantDatabaseRecord, Task>? Writing { get; set; }

    public void Die() => _dead = true;

    /// <summary>Dies instead of recording this step.</summary>
    public void DieBefore(TenantProvisioningStep step) =>
        Writing = row =>
        {
            if (row.Step == step)
            {
                Die();
            }
            return Task.CompletedTask;
        };

    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            Writing is { } writing
            && eventData
                .Context!.ChangeTracker.Entries<TenantDatabaseRecord>()
                .SingleOrDefault()
                ?.Entity
                is { } row
        )
        {
            await writing(row);
        }
        RequireAlive();
        return result;
    }

    public ValueTask<InterceptionResult> ConnectionOpeningAsync(
        System.Data.Common.DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        RequireAlive();
        return ValueTask.FromResult(result);
    }

    private void RequireAlive()
    {
        if (_dead)
        {
            throw new IOException("the process died near server-name");
        }
    }
}
