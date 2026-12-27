using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Scoping;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// Adoption, migration, states and credentials of the tenant databases.
public sealed class TenantOperationsTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public Task A_database_with_data_is_adopted_under_its_index() =>
        AdoptAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_database_with_data_is_adopted_under_its_index_on_the_test_server() =>
        AdoptAsync(server: true);

    [Fact]
    public async Task An_index_in_use_is_refused()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await fixture.AddLegacyAsync("old");
        ProvisioningProcess process = fixture.Process();
        Assert.Null((await process.CreateAsync("a")).ErrorType);
        Assert.Null(
            (await process.CreateAsync("b", TenantStart.Suspended)).ErrorType
        );
        await process.Provisioning.RetireAsync("b", CancellationToken.None);
        TenantConnections connections = fixture.ConnectionsOf("old");

        foreach (short index in new short[] { 1, 2 })
        {
            Assert.Equal(
                new("old", 0, "IndexInUse"),
                await process.AdoptAsync("old", index, connections)
            );
        }
        foreach (short index in new short[] { 0, -1 })
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                process.AdoptAsync("old", index, connections)
            );
        }
        await Assert.ThrowsAsync<ArgumentException>(() =>
            process.AdoptAsync("old", 3, new(" ", null, null))
        );

        Assert.Equal(2, await fixture.CountAsync<TenantDatabaseRecord>());
        Assert.Null(
            (await process.AdoptAsync("old", 3, connections)).ErrorType
        );
        // The same tenant has one index.
        Assert.Equal(
            "IndexInUse",
            (await process.AdoptAsync("old", 4, connections)).ErrorType
        );
    }

    [Fact]
    public Task An_id_like_the_one_of_a_tenant_is_refused() =>
        SimilarAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_id_like_the_one_of_a_tenant_is_refused_on_the_test_server() =>
        SimilarAsync(server: true);

    [Fact]
    public async Task A_creation_and_an_adoption_never_go_on_with_each_other()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await fixture.AddLegacyAsync("adopted");
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Before = (call, _, _) =>
                call == "migrate"
                    ? throw new InvalidOperationException()
                    : Task.CompletedTask
        );
        Assert.Equal(3, (await process.CreateAsync("created")).LastStep);
        TenantConnections connections = fixture.ConnectionsOf("adopted");
        Assert.Equal(
            3,
            (await process.AdoptAsync("adopted", 2, connections)).LastStep
        );
        process.Databases.Before = null;

        Assert.Equal(
            new("adopted", 3, "OtherOrigin"),
            await process.CreateAsync("adopted")
        );
        Assert.Equal(
            new("created", 3, "OtherOrigin"),
            await process.AdoptAsync(
                "created",
                1,
                fixture.ConnectionsOf("created")
            )
        );

        Assert.Equal(0, process.Databases.Count("create:adopted"));
        Assert.Null((await process.CreateAsync("created")).ErrorType);
        Assert.Null(
            (await process.AdoptAsync("adopted", 2, connections)).ErrorType
        );
    }

    [Fact]
    public async Task An_adoption_goes_on_with_the_connections_of_the_last_call()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await fixture.AddLegacyAsync("old");
        ProvisioningProcess process = fixture.Process();
        TenantConnections right = fixture.ConnectionsOf("old") with
        {
            Sealer = fixture.Catalog.Rotated("old"),
        };

        Assert.Equal(
            new("old", 5, "Unreachable"),
            await process.AdoptAsync(
                "old",
                1,
                right with
                {
                    Application = fixture.Catalog.Unreachable(),
                    Retention = right.Application,
                }
            )
        );
        Assert.Equal(
            new("old", 7, null),
            await process.AdoptAsync("old", 1, right)
        );

        Assert.Equal("old", await process.Host.OwnerInAsync("old"));
        Assert.Equal(
            0,
            await fixture.CountAsync<TenantRetentionConnectionRecord>()
        );
        // After its end the same call changes nothing, and another one says so.
        Assert.Equal(
            new("old", 7, null),
            await process.AdoptAsync("old", 1, right)
        );
        Assert.Equal(
            new("old", 7, "OtherConnections"),
            await process.AdoptAsync("old", 1, right with { Sealer = null })
        );
    }

    // The table is there and its row cannot be read: that is not a database
    // without an identity.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_identity_that_cannot_be_read_stops_the_migration(
        bool adopt
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null((await fixture.Process().CreateAsync("owner")).ErrorType);
        ProvisioningProcess process = fixture.Process(databases =>
        {
            databases.Mistaken["b"] = "owner";
            databases.Owner = options =>
                options.AddInterceptors(new UnreadableIdentity());
        });

        TenantProvisioningResult result = adopt
            ? await process.AdoptAsync("b", 2, fixture.ConnectionsOf("owner"))
            : await process.CreateAsync("b");

        Assert.Equal(new("b", 2, nameof(IOException)), result);
        Assert.Equal(0, process.Databases.Count("migrate:b"));
    }

    [Fact]
    public Task Every_ready_database_is_migrated() =>
        MigrateAllAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Every_ready_database_is_migrated_on_the_test_server() =>
        MigrateAllAsync(server: true);

    [Fact]
    public async Task A_migration_that_lost_its_lease_writes_no_version()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null((await fixture.Process().CreateAsync("a")).ErrorType);
        var block = new Block("migrate");
        ProvisioningProcess slow = fixture.Process(
            databases =>
            {
                databases.Version = 2;
                databases.Before = block.RunAsync;
            },
            times: TenantLeaseTimes.Default with
            {
                Renewal = TimeSpan.FromHours(1),
            }
        );
        Task<IReadOnlyList<TenantProvisioningResult>> running =
            slow.Provisioning.MigrateAllAsync(1, CancellationToken.None);
        await block.Entered.WaitAsync(Guard);
        fixture.Catalog.Clock.Advance(TimeSpan.FromMinutes(3));
        ProvisioningProcess next = fixture.Process(databases =>
            databases.Version = 3
        );
        Assert.Null(
            Assert
                .Single(
                    await next.Provisioning.MigrateAllAsync(
                        1,
                        CancellationToken.None
                    )
                )
                .ErrorType
        );

        block.Release();

        Assert.Equal(
            [new("a", 4, "LeaseLost")],
            await running.WaitAsync(Guard)
        );
        Assert.Equal(3, (await fixture.IdentityAsync("a"))!.SchemaVersion);
    }

    [Fact]
    public async Task A_suspended_tenant_takes_an_import_and_is_resumed()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process();
        ITenantProvisioning provisioning = process.Provisioning;
        Assert.Null(
            (await process.CreateAsync("a", TenantStart.Suspended)).ErrorType
        );
        IHost application = await fixture.Catalog.StartAsync();
        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            application.OwnerInAsync("a")
        );

        await provisioning.RunMaintenanceAsync(
            "a",
            async token =>
            {
                Assert.Equal("a", process.Host.Scope().Current);
                await using TenantDb database = await process
                    .Host.Databases()
                    .CreateDbContextAsync(token);
                Assert.Equal("a", await database.OwnerAsync());
            },
            CancellationToken.None
        );
        Assert.Null(process.Host.Scope().Current);
        // The error of the work is the caller's own.
        await Assert.ThrowsAsync<FormatException>(() =>
            provisioning.RunMaintenanceAsync(
                "a",
                _ => throw new FormatException(),
                CancellationToken.None
            )
        );
        await provisioning.ResumeAsync("a", CancellationToken.None);
        await provisioning.ResumeAsync("a", CancellationToken.None);
        await application.Catalog().ReadAsync(CancellationToken.None);
        Assert.Equal("a", await application.OwnerInAsync("a"));

        await provisioning.SuspendAsync("a", CancellationToken.None);
        await provisioning.SuspendAsync("a", CancellationToken.None);
        await application.Catalog().ReadAsync(CancellationToken.None);
        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            application.OwnerInAsync("a")
        );
        await Assert.ThrowsAsync<TenantUnknownException>(() =>
            provisioning.RunMaintenanceAsync(
                "b",
                _ => Task.CompletedTask,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task A_tenant_whose_creation_did_not_end_is_only_retired()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Before = (call, _, _) =>
                call == "migrate"
                    ? throw new InvalidOperationException()
                    : Task.CompletedTask
        );
        ITenantProvisioning provisioning = process.Provisioning;
        Assert.Equal(3, (await process.CreateAsync("typo")).LastStep);

        foreach (
            Func<string, CancellationToken, Task> change in new Func<
                string,
                CancellationToken,
                Task
            >[]
            {
                provisioning.ResumeAsync,
                provisioning.SuspendAsync,
            }
        )
        {
            await provisioning.RefusedAsync("NotReady", _ =>
                change("typo", CancellationToken.None)
            );
        }
        await Assert.ThrowsAsync<TenantUnknownException>(() =>
            provisioning.RunMaintenanceAsync(
                "typo",
                _ => Task.CompletedTask,
                CancellationToken.None
            )
        );
        Assert.Equal(
            TenantState.Provisioning,
            (await fixture.RowAsync("typo")).State
        );

        await provisioning.RetireAsync("typo", CancellationToken.None);

        Assert.Equal(
            TenantState.Retired,
            (await fixture.RowAsync("typo")).State
        );
        Assert.Equal(
            0,
            await fixture.CountAsync<TenantApplicationConnectionRecord>()
        );
    }

    [Fact]
    public async Task A_retired_tenant_gives_nothing_back()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Connections = connection =>
                new(connection, connection, connection)
        );
        ITenantProvisioning provisioning = process.Provisioning;
        Assert.Null((await process.CreateAsync("a")).ErrorType);

        // Its requests may still run.
        await provisioning.RefusedAsync("NotSuspended", item =>
            item.RetireAsync("a", CancellationToken.None)
        );
        Assert.Equal("a", await process.Host.OwnerInAsync("a"));
        await provisioning.SuspendAsync("a", CancellationToken.None);
        await provisioning.RetireAsync("a", CancellationToken.None);
        await provisioning.RetireAsync("a", CancellationToken.None);

        Assert.Equal(
            0,
            await fixture.CountAsync<TenantApplicationConnectionRecord>()
                + await fixture.CountAsync<TenantSealerConnectionRecord>()
                + await fixture.CountAsync<TenantRetentionConnectionRecord>()
        );
        Assert.Equal(new("a", 7, "Retired"), await process.CreateAsync("a"));
        Assert.Null((await process.CreateAsync("b")).ErrorType);
        Assert.Equal(2, (await fixture.RowAsync("b")).Index);
        foreach (string unknown in new[] { "a", "nobody" })
        {
            await Assert.ThrowsAsync<TenantUnknownException>(() =>
                provisioning.ResumeAsync(unknown, CancellationToken.None)
            );
            await Assert.ThrowsAsync<TenantUnknownException>(() =>
                provisioning.ReplaceConnectionAsync(
                    unknown,
                    TenantDatabaseAccess.Application,
                    fixture.Catalog.Connections["b"],
                    CancellationToken.None
                )
            );
        }
    }

    [Fact]
    public Task A_connection_is_replaced_while_requests_run() =>
        ReplaceAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_connection_is_replaced_while_requests_run_on_the_test_server() =>
        ReplaceAsync(server: true);

    [Fact]
    public async Task A_connection_to_the_wrong_database_replaces_nothing()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process();
        Assert.Null((await process.CreateAsync("a")).ErrorType);
        Assert.Null((await process.CreateAsync("b")).ErrorType);
        await using AccountDb account = fixture.Catalog.PlainAccount();
        TenantApplicationConnectionRecord before = await account
            .Set<TenantApplicationConnectionRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Index == 1);

        foreach (
            (string wrong, string reason) in new[]
            {
                (fixture.Catalog.Connections["b"], "Identity"),
                (fixture.Catalog.Unreachable(), "Unreachable"),
                ("secret-text", "Unreachable"),
            }
        )
        {
            TenantProvisioningException error =
                await process.Provisioning.RefusedAsync(reason, item =>
                    item.ReplaceConnectionAsync(
                        "a",
                        TenantDatabaseAccess.Application,
                        wrong,
                        CancellationToken.None
                    )
                );
            Assert.DoesNotContain(
                wrong,
                error.ToString(),
                StringComparison.Ordinal
            );
        }

        Assert.Equivalent(
            before,
            await account
                .Set<TenantApplicationConnectionRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Index == 1)
        );
    }

    // A leaked credential is replaced although the migration is still to run,
    // and a role can get its first connection.
    [Fact]
    public async Task A_connection_is_replaced_before_the_migration()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null((await fixture.Process().CreateAsync("a")).ErrorType);
        ProvisioningProcess process = fixture.Process(options: options =>
            options.RequiredSchemaVersion = 2
        );

        await process.Provisioning.ReplaceConnectionAsync(
            "a",
            TenantDatabaseAccess.Sealer,
            fixture.Catalog.Rotated("a"),
            CancellationToken.None
        );

        await using AccountDb account = fixture.Catalog.PlainAccount();
        Assert.Equal(
            1,
            (
                await account.Set<TenantSealerConnectionRecord>().SingleAsync()
            ).CredentialVersion
        );
    }

    [Fact]
    public async Task Every_connection_is_protected_again_and_a_failure_is_told()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Connections = connection =>
                new(connection, connection, null)
        );
        foreach (string tenant in new[] { "a", "b", "c" })
        {
            Assert.Null((await process.CreateAsync(tenant)).ErrorType);
        }
        await fixture.Catalog.ChangeAsync(async account =>
            (
                await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync(row => row.Index == 2)
            ).Sealed = "secret"
        );
        Dictionary<short, string> before = await SealedAsync();

        TenantProvisioningException error =
            await process.Provisioning.RefusedAsync("ResealIncomplete", item =>
                item.ResealAsync(CancellationToken.None)
            );

        Assert.Contains("1 tenant", error.Message, StringComparison.Ordinal);
        Dictionary<short, string> after = await SealedAsync();
        Assert.NotEqual(before[1], after[1]);
        Assert.Equal(before[2], after[2]);
        Assert.NotEqual(before[3], after[3]);
        Assert.Equal("a", await process.Host.OwnerInAsync("a"));
        await using (AccountDb account = fixture.Catalog.PlainAccount())
        {
            Assert.All(
                await account.Set<TenantSealerConnectionRecord>().ToListAsync(),
                row => Assert.Equal(1, row.CredentialVersion)
            );
        }
        await process.Provisioning.ReplaceConnectionAsync(
            "b",
            TenantDatabaseAccess.Application,
            fixture.Catalog.Connections["b"],
            CancellationToken.None
        );
        await process.Provisioning.ResealAsync(CancellationToken.None);

        async Task<Dictionary<short, string>> SealedAsync()
        {
            await using AccountDb account = fixture.Catalog.PlainAccount();
            return await account
                .Set<TenantApplicationConnectionRecord>()
                .ToDictionaryAsync(row => row.Index, row => row.Sealed);
        }
    }

    [Fact]
    public async Task Every_change_of_a_tenant_is_audited_without_a_connection()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(services: Audited);
        ITenantProvisioning provisioning = process.Provisioning;

        Assert.Null((await process.CreateAsync("a")).ErrorType);
        await provisioning.SuspendAsync("a", CancellationToken.None);
        await provisioning.ResumeAsync("a", CancellationToken.None);
        await provisioning.ReplaceConnectionAsync(
            "a",
            TenantDatabaseAccess.Sealer,
            fixture.Catalog.Rotated("a"),
            CancellationToken.None
        );
        await provisioning.ResealAsync(CancellationToken.None);
        await provisioning.SuspendAsync("a", CancellationToken.None);
        using (
            process
                .Host.Services.GetRequiredService<IAuditScope>()
                .RunAs(new("operator", AuditActorKind.Service))
        )
        {
            await provisioning.RetireAsync("a", CancellationToken.None);
        }

        await using AccountDb account = fixture.Catalog.PlainAccount();
        List<AuditEntryRecord> entries = await account
            .Set<AuditEntryRecord>()
            .ToListAsync();
        Assert.Equal(
            [
                "tenancy.connection-replaced",
                "tenancy.connections-resealed",
                "tenancy.tenant-activated",
                "tenancy.tenant-created",
                "tenancy.tenant-resumed",
                "tenancy.tenant-retired",
                "tenancy.tenant-suspended",
                "tenancy.tenant-suspended",
            ],
            entries
                .Select(entry => entry.ReasonCode)
                .Order(StringComparer.Ordinal)
        );
        Assert.All(entries, entry =>
        {
            Assert.Equal("a", entry.EntityKey);
            Assert.Equal("tasselli.tenant-database", entry.EntityType);
            Assert.Contains("index", entry.Payload, StringComparison.Ordinal);
            Assert.DoesNotContain(
                ".db",
                entry.Payload,
                StringComparison.Ordinal
            );
            Assert.Equal(
                entry.ReasonCode == "tenancy.tenant-retired"
                    ? "operator"
                    : "tasselli.tenancy",
                entry.PerformedByKey
            );
        });
        Assert.Contains(
            "sealer",
            entries
                .Single(entry =>
                    entry.ReasonCode == "tenancy.connection-replaced"
                )
                .Payload,
            StringComparison.Ordinal
        );
    }

    // The entry and the change commit together or not at all.
    [Fact]
    public async Task A_change_that_cannot_be_audited_is_not_made()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null((await fixture.Process().CreateAsync("a")).ErrorType);
        // The default partition names no database.
        ProvisioningProcess process = fixture.Process(services: services =>
            services.AddTasselliAuditTrail<AccountDb>()
        );

        Assert.Equal(
            new("b", 0, "Audit.InvalidPartition"),
            await process.CreateAsync("b")
        );
        await Assert.ThrowsAsync<AuditException>(() =>
            process.Provisioning.SuspendAsync("a", CancellationToken.None)
        );

        Assert.Equal(1, await fixture.CountAsync<TenantDatabaseRecord>());
        Assert.Equal(TenantState.Active, (await fixture.RowAsync("a")).State);
        Assert.Equal(0, await fixture.CountAsync<AuditEntryRecord>());
    }

    // A program of the host catches it and reads the reason.
    [Fact]
    public void The_refusal_of_an_operation_is_a_public_type()
    {
        Type type = typeof(TenantProvisioningException);

        Assert.True(type.IsPublic && type.IsSealed);
        Assert.Equal(typeof(InvalidOperationException), type.BaseType);
        Assert.Empty(type.GetConstructors());
        Assert.Empty(type.GetFields());
    }

    [Fact]
    public async Task The_registration_needs_the_catalog_and_comes_once()
    {
        var services = new ServiceCollection();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliTenantProvisioning<
                AccountDb,
                TenantDb,
                TestDatabaseHost
            >()
        );
        services.AddTasselliTenantDatabases<AccountDb, TenantDb>((_, _) => { });
        Assert.DoesNotContain(services, item =>
            item.ServiceType == typeof(ITenantProvisioning)
        );
        services.AddTasselliTenantProvisioning<
            AccountDb,
            TenantDb,
            TestDatabaseHost
        >();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliTenantProvisioning<
                AccountDb,
                TenantDb,
                TestDatabaseHost
            >()
        );

        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Throws<OptionsValidationException>(() =>
            fixture
                .Process(configure: options => options.RequiredAccess.Clear())
                .Host.Services.GetRequiredService<
                    IOptions<TenantProvisioningOptions>
                >()
                .Value
        );
    }

    private static async Task SimilarAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        await fixture.AddLegacyAsync("old");
        ProvisioningProcess process = fixture.Process();
        Assert.Null((await process.CreateAsync("team-7")).ErrorType);
        Assert.Null(
            (await process.CreateAsync("gone", TenantStart.Suspended)).ErrorType
        );
        await process.Provisioning.RetireAsync("gone", CancellationToken.None);

        foreach (string id in new[] { "Team-7", "team-7 ", "GONE" })
        {
            Assert.Equal(new(id, 0, "IdInUse"), await process.CreateAsync(id));
            Assert.Equal(
                new(id, 0, "IdInUse"),
                await process.AdoptAsync(id, 9, fixture.ConnectionsOf("old"))
            );
        }

        Assert.Equal(2, await fixture.CountAsync<TenantDatabaseRecord>());
        // The tenant itself, and an id that differs in more, go on.
        Assert.Null((await process.CreateAsync("team-7")).ErrorType);
        Assert.Null((await process.CreateAsync("team-70")).ErrorType);
    }

    private static async Task AdoptAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        await fixture.AddLegacyAsync("old");
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Version = 3
        );

        Assert.Equal(
            new("old", 7, null),
            await process.AdoptAsync("old", 7, fixture.ConnectionsOf("old"))
        );
        Assert.Equal(new("new", 7, null), await process.CreateAsync("new"));

        TenantDatabaseRecord row = await fixture.RowAsync("old");
        Assert.Equal(7, row.Index);
        Assert.True(row.Adopted);
        Assert.Equal(8, (await fixture.RowAsync("new")).Index);
        TenantIdentityRecord identity = (await fixture.IdentityAsync("old"))!;
        Assert.Equal(row.InstanceId, identity.InstanceId);
        Assert.Equal(7, identity.Index);
        Assert.Equal(3, identity.SchemaVersion);
        Assert.Equal(0, process.Databases.Count("create:old"));
        // The note was there before.
        Assert.Equal("old", await process.Host.OwnerInAsync("old"));

        // Another tenant cannot adopt it, whatever index it names.
        fixture.Catalog.Connections["thief"] = fixture.Catalog.Connections[
            "old"
        ];
        Assert.Equal(
            new("thief", 2, "Identity"),
            await process.AdoptAsync("thief", 9, fixture.ConnectionsOf("thief"))
        );
        Assert.Equal(0, process.Databases.Count("migrate:thief"));
        Assert.Equivalent(identity, await fixture.IdentityAsync("old"));
    }

    private static async Task MigrateAllAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        ProvisioningProcess first = fixture.Process();
        foreach (string tenant in new[] { "a", "broken", "bare", "gone", "z" })
        {
            Assert.Null(
                (
                    await first.CreateAsync(
                        tenant,
                        tenant is "z" or "gone"
                            ? TenantStart.Suspended
                            : TenantStart.Active
                    )
                ).ErrorType
            );
        }
        await first.Provisioning.RetireAsync("gone", CancellationToken.None);
        first.Databases.Before = (_, _, _) =>
            throw new InvalidOperationException();
        await first.CreateAsync("unfinished");
        await using (TenantDb bare = fixture.Catalog.PlainTenant("bare"))
        {
            await bare.Set<TenantIdentityRecord>().ExecuteDeleteAsync();
        }
        int running = 0;
        int most = 0;
        ProvisioningProcess process = fixture.Process(databases =>
        {
            databases.Version = 2;
            databases.Before = async (call, target, token) =>
            {
                if (call != "migrate")
                {
                    return;
                }
                int now = Interlocked.Increment(ref running);
                InterlockedMax(ref most, now);
                await Task.Delay(50, token);
                Interlocked.Decrement(ref running);
                if (target.TenantId == "broken")
                {
                    throw new TimeoutException("secret");
                }
            };
        });
        TenantDatabaseRecord before = await fixture.RowAsync("a");

        IReadOnlyList<TenantProvisioningResult> results =
            await process.Provisioning.MigrateAllAsync(
                2,
                CancellationToken.None
            );

        Assert.Equal(
            [
                new("a", 5, null),
                new("broken", 3, nameof(TimeoutException)),
                new("bare", 0, "IdentityMissing"),
                new("z", 5, null),
            ],
            results
        );
        Assert.InRange(most, 1, 2);
        Assert.Equal(0, process.Databases.Count("migrate:bare"));
        Assert.Null(await fixture.IdentityAsync("bare"));
        Assert.Equal(2, (await fixture.IdentityAsync("a"))!.SchemaVersion);
        Assert.Equal(1, (await fixture.IdentityAsync("broken"))!.SchemaVersion);
        Assert.Equal(2, (await fixture.IdentityAsync("z"))!.SchemaVersion);
        TenantDatabaseRecord after = await fixture.RowAsync("a");
        Assert.Equal(TenantState.Active, after.State);
        Assert.Equal(before.Step, after.Step);
        Assert.Null(after.LeaseExpiresUtcTicks);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            process.Provisioning.MigrateAllAsync(0, CancellationToken.None)
        );

        static void InterlockedMax(ref int most, int now)
        {
            int seen;
            while (
                (seen = Volatile.Read(ref most)) < now
                && Interlocked.CompareExchange(ref most, now, seen) != seen
            ) { }
        }
    }

    private static async Task ReplaceAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        ProvisioningProcess process = fixture.Process();
        Assert.Null((await process.CreateAsync("a")).ErrorType);
        IHost application = await fixture.Catalog.StartAsync();
        string rotated = fixture.Catalog.Rotated("a");
        using var stop = new CancellationTokenSource();
        var requests = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                Assert.Equal("a", await application.OwnerInAsync("a"));
            }
        });

        await process.Provisioning.ReplaceConnectionAsync(
            "a",
            TenantDatabaseAccess.Application,
            rotated,
            CancellationToken.None
        );
        await application.Catalog().ReadAsync(CancellationToken.None);
        Assert.Equal("a", await application.OwnerInAsync("a"));
        string? used = null;
        await application
            .Scope()
            .RunAsync(
                "a",
                async token =>
                {
                    await using TenantDb database = await application
                        .Databases()
                        .CreateDbContextAsync(token);
                    used = database.Database.GetConnectionString();
                },
                CancellationToken.None
            );
        await stop.CancelAsync();
        await requests.WaitAsync(Guard);

        Assert.Equal(rotated, used);
        await using AccountDb account = fixture.Catalog.PlainAccount();
        Assert.Equal(
            2,
            (
                await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync()
            ).CredentialVersion
        );
    }

    private static void Audited(IServiceCollection services)
    {
        services.AddSingleton<IAuditPartitionResolver, AccountPartition>();
        services.AddTasselliAuditTrail<AccountDb>();
    }

    private sealed class AccountPartition : IAuditPartitionResolver
    {
        public ValueTask<string> ResolveAsync(
            AuditPartitionRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult("s0.c-account");
    }

    // Fails each read of the identity row, and no other command.
    private sealed class UnreadableIdentity : DbCommandInterceptor
    {
        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        ) =>
            command.CommandText.Contains(
                "FROM \"tenancy_identity\"",
                StringComparison.Ordinal
            )
                ? throw new IOException("a lock on server-name")
                : ValueTask.FromResult(result);
    }
}
