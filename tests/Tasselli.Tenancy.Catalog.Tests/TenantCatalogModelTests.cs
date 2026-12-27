using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Secrets;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// The tables of the catalog and of the identity, and the sealed connections.
public sealed class TenantCatalogModelTests
{
    private const string Connection = "Host=db;Username=a;Password=secret";

    private static readonly ISecretProtector Protector =
        new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );

    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void The_tables_fit_every_provider(string provider)
    {
        void Use(DbContextOptionsBuilder options) =>
            _ = provider switch
            {
                "sqlite" => options.UseSqlite("Data Source=:memory:"),
                "postgres" => options.UseNpgsql("Host=none"),
                _ => options.UseSqlServer("Server=none"),
            };
        var account = new DbContextOptionsBuilder<AccountDb>();
        Use(account);
        using var accounts = new AccountDb(account.Options);
        var tenant = new DbContextOptionsBuilder<TenantDb>();
        Use(tenant);
        using var tenants = new TenantDb(tenant.Options);

        string catalog = accounts.Database.GenerateCreateScript();
        string identity = tenants.Database.GenerateCreateScript();

        Assert.All(
            [
                "tenancy_databases",
                "tenancy_connections",
                "tenancy_sealer_connections",
                "tenancy_retention_connections",
            ],
            table =>
            {
                Assert.Contains(table, catalog, StringComparison.Ordinal);
                Assert.DoesNotContain(
                    table,
                    identity,
                    StringComparison.Ordinal
                );
            }
        );
        Assert.Contains("tenancy_identity", identity, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "tenancy_identity",
            catalog,
            StringComparison.Ordinal
        );
        // A chosen index for an adopted database, never one of the server.
        Assert.False(
            accounts
                .Model.FindEntityType(typeof(TenantDatabaseRecord))!
                .FindProperty(nameof(TenantDatabaseRecord.Index))!
                .ValueGenerated.HasFlag(
                    Microsoft.EntityFrameworkCore.Metadata.ValueGenerated.OnAdd
                )
        );
        if (provider == "sqlserver")
        {
            Assert.Contains(
                "[TenantIdHash] varchar(64) NOT NULL",
                catalog,
                StringComparison.Ordinal
            );
            Assert.Contains(
                "[TenantIdHash] varchar(64) NOT NULL",
                identity,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public Task Stored_ids_that_differ_only_in_case_stay_two_tenants() =>
        CaseAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Stored_ids_that_differ_only_in_case_stay_two_tenants_on_the_test_server() =>
        CaseAsync(server: true);

    [Fact]
    public Task A_database_holds_one_identity() => IdentityAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_database_holds_one_identity_on_the_test_server() =>
        IdentityAsync(server: true);

    [Fact]
    public void A_sealed_connection_opens_only_for_its_tenant_index_and_role()
    {
        string value = TenantConnectionSeal.Seal(
            Protector,
            "team-7",
            7,
            TenantDatabaseAccess.Application,
            Connection
        );

        Assert.DoesNotContain("secret", value, StringComparison.Ordinal);
        Assert.Equal(
            Connection,
            Open("team-7", 7, TenantDatabaseAccess.Application)
        );
        Assert.All(
            new (string Tenant, short Index, TenantDatabaseAccess Access)[]
            {
                ("Team-7", 7, TenantDatabaseAccess.Application),
                ("team-8", 7, TenantDatabaseAccess.Application),
                ("team-7", 8, TenantDatabaseAccess.Application),
                ("team-7", 7, TenantDatabaseAccess.Sealer),
                ("team-7", 7, TenantDatabaseAccess.Retention),
            },
            item =>
                Assert.ThrowsAny<CryptographicException>(() =>
                    Open(item.Tenant, item.Index, item.Access)
                )
        );

        string Open(string tenant, short index, TenantDatabaseAccess access) =>
            TenantConnectionSeal.Open(Protector, tenant, index, access, value);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData(null)]
    public void A_connection_that_the_catalog_cannot_store_is_refused(
        string? connection
    )
    {
        connection ??= new string('x', TenantConnectionSeal.MaximumLength);

        ArgumentException error = Assert.ThrowsAny<ArgumentException>(() =>
            TenantConnectionSeal.Seal(
                Protector,
                "team-7",
                7,
                TenantDatabaseAccess.Application,
                connection
            )
        );

        Assert.DoesNotContain("xxx", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_records_print_nothing_of_a_tenant() =>
        Assert.All(
            new object[]
            {
                new TenantDatabaseRecord { TenantId = "team-7" },
                new TenantApplicationConnectionRecord { Sealed = "team-7" },
                new TenantIdentityRecord(),
                new TenantCatalogRow(
                    7,
                    "team-7",
                    TenantState.Active,
                    Guid.Empty,
                    []
                ),
                new TenantDatabaseHandle(7, "team-7"),
                new TenantCredential(1, "team-7"),
            },
            item =>
                Assert.DoesNotContain(
                    "team-7",
                    item.ToString(),
                    StringComparison.Ordinal
                )
        );

    private static async Task CaseAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "Team-7",
            "team-7"
        );
        Microsoft.Extensions.Hosting.IHost host = await fixture.StartAsync();

        Assert.Equal("Team-7", await host.OwnerInAsync("Team-7"));
        Assert.Equal("team-7", await host.OwnerInAsync("team-7"));
        // The table refuses a second row for one of them.
        await Assert.ThrowsAsync<DbUpdateException>(() =>
            fixture.ChangeAsync(account =>
            {
                account.Add(
                    new TenantDatabaseRecord { Index = 9, TenantId = "team-7" }
                );
                return Task.CompletedTask;
            })
        );
    }

    private static async Task IdentityAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "team-7"
        );
        await using TenantDb tenant = fixture.PlainTenant("team-7");
        tenant.Add(new TenantIdentityRecord { TenantIdHash = "other" });

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            tenant.SaveChangesAsync()
        );
    }
}
