using System.Globalization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// The catalog router over tenant databases that a fixture created already, for
// the tests that also run with the fake one. The catalog is on SQLite, in the
// place of the account database; database 0 stays the one of the fixture.
internal sealed class CatalogTenants<TTenant> : IAsyncDisposable
    where TTenant : DbContext
{
    private readonly string _path = Path.Combine(
        Path.GetTempPath(),
        "tasselli-catalog-" + Guid.NewGuid().ToString("N") + ".db"
    );
    private readonly ServiceProvider _services;

    public ITenantDatabaseRouter Router =>
        _services.GetRequiredService<ITenantDatabaseRouter>();

    // The index of the running tenant; null outside one.
    public short? Running =>
        _services.GetRequiredService<ITenantScope>().Current is { } tenant
            ? short.Parse(tenant.AsSpan(1), CultureInfo.InvariantCulture)
            : null;

    private CatalogTenants(bool server)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ISecretProtector>(
            new DataProtectionSecretProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        services.AddDbContextFactory<CatalogOnly>(options =>
            options.UseSqlite("Data Source=" + _path + ";Pooling=False")
        );
        services.AddTasselliTenantDatabases<CatalogOnly, TTenant>(
            (options, connection) =>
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
        );
        _services = services.BuildServiceProvider();
    }

    // Lists each database under its index and writes its identity row.
    public static async Task<CatalogTenants<TTenant>> CreateAsync(
        bool server,
        IReadOnlyDictionary<short, Func<TTenant>> databases
    )
    {
        var tenants = new CatalogTenants<TTenant>(server);
        await using CatalogOnly catalog = tenants.Catalog();
        await catalog.Database.EnsureCreatedAsync();
        foreach ((short index, Func<TTenant> open) in databases)
        {
            string tenantId =
                "t" + index.ToString(CultureInfo.InvariantCulture);
            var instance = Guid.NewGuid();
            await using TTenant database = open();
            catalog.Add(
                new TenantDatabaseRecord
                {
                    Index = index,
                    TenantId = tenantId,
                    State = TenantState.Active,
                    Step = TenantProvisioningStep.Completed,
                    InstanceId = instance,
                }
            );
            catalog.Add(
                new TenantApplicationConnectionRecord
                {
                    Index = index,
                    CredentialVersion = 1,
                    Sealed = TenantConnectionSeal.Seal(
                        tenants._services.GetRequiredService<ISecretProtector>(),
                        tenantId,
                        index,
                        TenantDatabaseAccess.Application,
                        database.Database.GetConnectionString()!
                    ),
                }
            );
            database.Add(
                new TenantIdentityRecord
                {
                    TenantIdHash = TenantIdHashes.Of(tenantId),
                    Index = index,
                    InstanceId = instance,
                }
            );
            await database.SaveChangesAsync();
        }
        await catalog.SaveChangesAsync();
        return tenants;
    }

    public Task SuspendAsync(short index) =>
        ChangeAsync(index, row => row.State = TenantState.Suspended);

    public Task ResumeAsync(short index) =>
        ChangeAsync(index, row => row.State = TenantState.Active);

    // The identity row of the database no longer matches, so the router
    // answers TenantUnavailableException for it.
    public Task BreakAsync(short index) =>
        ChangeAsync(index, row => row.InstanceId = Guid.NewGuid());

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        File.Delete(_path);
    }

    private CatalogOnly Catalog() =>
        _services
            .GetRequiredService<IDbContextFactory<CatalogOnly>>()
            .CreateDbContext();

    private async Task ChangeAsync(
        short index,
        Action<TenantDatabaseRecord> change
    )
    {
        await using (CatalogOnly catalog = Catalog())
        {
            change(
                await catalog
                    .Set<TenantDatabaseRecord>()
                    .SingleAsync(row => row.Index == index)
            );
            await catalog.SaveChangesAsync();
        }
        // A list is a new read of the catalog.
        await foreach (TenantDatabase _ in Router.AllAsync(default)) { }
    }

    internal sealed class CatalogOnly(DbContextOptions<CatalogOnly> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliTenantCatalog();
    }
}
