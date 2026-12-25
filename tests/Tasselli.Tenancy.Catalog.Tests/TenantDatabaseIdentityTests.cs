using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// The check that a connection reaches the database it was meant for, and the
// credentials that change while the host runs.
public sealed class TenantDatabaseIdentityTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public Task Swapped_connections_are_refused() =>
        SwappedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Swapped_connections_are_refused_on_the_test_server() =>
        SwappedAsync(server: true);

    [Fact]
    public Task A_new_credential_is_used_without_a_pause() =>
        RotationAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_new_credential_is_used_without_a_pause_on_the_test_server() =>
        RotationAsync(server: true);

    // The account database goes back to a backup from before a rotation, and
    // the next rotation gives the same version to another connection.
    [Fact]
    public async Task A_credential_version_that_goes_down_is_used()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        string first = fixture.Connections["a"];
        await StoreAsync(2, fixture.Rotated("a"));
        await AssertUsedAsync(fixture.Rotated("a"));

        await StoreAsync(1, first);
        await AssertUsedAsync(first);
        int opened = fixture.Tenants.Opened;
        await host.OwnerInAsync("a");
        // The query of the note, and no check again.
        Assert.Equal(opened + 1, fixture.Tenants.Opened);

        string other = first + ";Default Timeout=28";
        await StoreAsync(1, other);
        await AssertUsedAsync(other);

        async Task StoreAsync(long version, string connection)
        {
            await fixture.ChangeAsync(async account =>
            {
                TenantApplicationConnectionRecord row = await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync();
                row.CredentialVersion = version;
                row.Sealed = fixture.Seal("a", row.Index, connection);
            });
            // The check of the version before is old by now.
            fixture.Clock.Advance(TimeSpan.FromMinutes(3));
            await host.Catalog().ReadAsync(CancellationToken.None);
        }

        Task AssertUsedAsync(string connection) =>
            host.Scope()
                .RunAsync(
                    "a",
                    _ =>
                    {
                        using TenantDb database = host.Databases()
                            .CreateDbContext();
                        Assert.Equal(
                            connection,
                            database.Database.GetConnectionString()
                        );
                        return Task.CompletedTask;
                    },
                    CancellationToken.None
                );
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("tenant")]
    [InlineData("index")]
    [InlineData("instance")]
    public async Task A_database_with_another_identity_is_refused(string wrong)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "good"
        );
        short index = await fixture.AddAsync(
            "secret-tenant",
            identity: row =>
            {
                switch (wrong)
                {
                    case "tenant":
                        row.TenantIdHash = TenantIdHashes.Of("Secret-tenant");
                        break;
                    case "index":
                        row.Index++;
                        break;
                    case "instance":
                        row.InstanceId = Guid.NewGuid();
                        break;
                    default:
                        break;
                }
            },
            identified: wrong != "missing"
        );
        IHost host = await fixture.StartAsync();
        using var mismatches = new Mismatches();

        TenantUnavailableException error =
            await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                host.OwnerInAsync("secret-tenant")
            );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.Router()
                .OpenAsync(
                    new(index),
                    TenantDatabaseAccess.Application,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("good", await host.OwnerInAsync("good"));
        Assert.DoesNotContain(
            "secret-tenant",
            error.ToString(),
            StringComparison.Ordinal
        );
        LogLine line = Assert.Single(fixture.Logs, item =>
            item.Level == LogLevel.Critical
        );
        Assert.Equal(
            $"Tenant database {index} does not hold the identity that the catalog names. It is not used.",
            line.Text
        );
        Assert.True(mismatches.Count >= 1);
        Assert.True(mismatches.Untagged);
    }

    [Fact]
    public async Task A_row_whose_tenant_was_changed_by_hand_is_refused()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        // The hash still names tenant a, whose database this is.
        await fixture.ChangeAsync(async account =>
        {
            TenantDatabaseRecord row = await account
                .Set<TenantDatabaseRecord>()
                .SingleAsync();
            string hash = row.TenantIdHash;
            row.TenantId = "b";
            row.TenantIdHash = hash;
            (
                await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync()
            ).Sealed = fixture.Seal("b", row.Index, fixture.Connections["a"]);
        });
        IHost host = await fixture.StartAsync();

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("b")
        );
    }

    [Fact]
    public async Task A_schema_below_the_required_one_is_refused()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        await fixture.AddAsync("old", identity: row => row.SchemaVersion = 11);
        await fixture.AddAsync("same", identity: row => row.SchemaVersion = 12);
        await fixture.AddAsync("newer", identity: row =>
            row.SchemaVersion = 13
        );
        IHost host = await fixture.StartAsync(options =>
            options.RequiredSchemaVersion = 12
        );

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("old")
        );
        Assert.Equal("same", await host.OwnerInAsync("same"));
        Assert.Equal("newer", await host.OwnerInAsync("newer"));
        Assert.DoesNotContain(fixture.Logs, item =>
            item.Level == LogLevel.Critical
        );
        Assert.Contains(fixture.Logs, item =>
            item.Text.Contains(
                "Tenant database 1 is unavailable for Application: Schema",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task A_check_is_renewed_after_half_of_its_interval()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync(options =>
            options.MaximumStaleness = TimeSpan.FromHours(1)
        );
        await host.Scope()
            .RunAsync(
                "a",
                async cancellationToken =>
                {
                    IDbContextFactory<TenantDb> databases = host.Databases();
                    int opened = fixture.Tenants.Opened;

                    fixture.Clock.Advance(TimeSpan.FromSeconds(150));
                    await (
                        await databases.CreateDbContextAsync(cancellationToken)
                    ).DisposeAsync();
                    Assert.Equal(opened, fixture.Tenants.Opened);

                    fixture.Clock.Advance(TimeSpan.FromSeconds(1));
                    await (
                        await databases.CreateDbContextAsync(cancellationToken)
                    ).DisposeAsync();
                    Assert.Equal(opened + 1, fixture.Tenants.Opened);

                    // The synchronous call lives on the last check.
                    fixture.Clock.Advance(TimeSpan.FromMinutes(5));
                    await databases.CreateDbContext().DisposeAsync();
                    fixture.Clock.Advance(TimeSpan.FromTicks(1));
                    Assert.Throws<TenantUnavailableException>(
                        databases.CreateDbContext
                    );
                    await (
                        await databases.CreateDbContextAsync(cancellationToken)
                    ).DisposeAsync();
                    await databases.CreateDbContext().DisposeAsync();
                },
                CancellationToken.None
            );
    }

    // A restored backup, or a host name that points at another server.
    [Fact]
    public async Task A_database_that_changes_is_noticed_and_no_longer_opened()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        await host.Scope()
            .RunAsync(
                "a",
                async cancellationToken =>
                {
                    IDbContextFactory<TenantDb> databases = host.Databases();
                    await using (TenantDb plain = fixture.PlainTenant("a"))
                    {
                        (
                            await plain
                                .Set<TenantIdentityRecord>()
                                .SingleAsync(cancellationToken)
                        ).InstanceId = Guid.NewGuid();
                        await plain.SaveChangesAsync(cancellationToken);
                    }
                    await databases.CreateDbContext().DisposeAsync();

                    fixture.Clock.Advance(TimeSpan.FromSeconds(151));
                    await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                        databases.CreateDbContextAsync(cancellationToken)
                    );
                    // The older success does not keep the wrong one open.
                    Assert.Throws<TenantUnavailableException>(
                        databases.CreateDbContext
                    );
                },
                CancellationToken.None
            );
    }

    // The catalog names a new instance, as after a restore: a check of the old
    // one is worth nothing, however young it is.
    [Fact]
    public async Task A_check_ends_with_the_instance_it_was_made_for()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        await host.Scope()
            .RunAsync(
                "a",
                async cancellationToken =>
                {
                    IDbContextFactory<TenantDb> databases = host.Databases();
                    await databases.CreateDbContext().DisposeAsync();
                    var renewed = Guid.NewGuid();
                    await fixture.ChangeAsync(async account =>
                        (
                            await account
                                .Set<TenantDatabaseRecord>()
                                .SingleAsync(
                                    row => row.TenantId == "a",
                                    cancellationToken
                                )
                        ).InstanceId = renewed
                    );
                    await host.Catalog().ReadAsync(cancellationToken);

                    Assert.Throws<TenantUnavailableException>(
                        databases.CreateDbContext
                    );
                    await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                        databases.CreateDbContextAsync(cancellationToken)
                    );

                    await using (TenantDb plain = fixture.PlainTenant("a"))
                    {
                        (
                            await plain
                                .Set<TenantIdentityRecord>()
                                .SingleAsync(cancellationToken)
                        ).InstanceId = renewed;
                        await plain.SaveChangesAsync(cancellationToken);
                    }
                    fixture.Clock.Advance(TimeSpan.FromSeconds(6));
                    await (
                        await databases.CreateDbContextAsync(cancellationToken)
                    ).DisposeAsync();
                    await databases.CreateDbContext().DisposeAsync();
                },
                CancellationToken.None
            );
    }

    [Fact]
    public async Task A_failure_answers_for_five_seconds()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();
        string connection = fixture.Connections["a"];
        fixture.Tenants.Before = (opened, _) =>
            opened == connection
                ? throw new IOException("Host=db;Password=secret")
                : Task.CompletedTask;

        await UnavailableAsync();
        int attempts = fixture.Tenants.Opened;
        await UnavailableAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(5));
        await UnavailableAsync();
        Assert.Equal(attempts, fixture.Tenants.Opened);
        Assert.Equal("b", await host.OwnerInAsync("b"));

        fixture.Tenants.Before = null;
        fixture.Clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal("a", await host.OwnerInAsync("a"));

        async Task UnavailableAsync()
        {
            TenantUnavailableException error =
                await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                    host.OwnerInAsync("a")
                );
            Assert.DoesNotContain(
                "secret",
                error.ToString(),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task One_check_runs_for_all_the_first_requests_of_a_tenant()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();
        // The check hangs until this test ends it.
        host
            .Services.GetRequiredService<TenantDatabases<TenantDb>>()
            .CheckLimit = TimeSpan.FromHours(1);
        string connection = fixture.Connections["a"];
        var hold = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var hangs = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Tenants.Before = (opened, _) =>
        {
            if (opened != connection)
            {
                return Task.CompletedTask;
            }
            hangs.TrySetResult();
            return hold.Task;
        };
        using var impatient = new CancellationTokenSource();

        Task first = host.Scope()
            .RunAsync("a", _ => Task.CompletedTask, impatient.Token);
        Task[] others =
        [
            .. Enumerable
                .Range(0, 20)
                .Select(_ =>
                    host.Scope()
                        .RunAsync(
                            "a",
                            _ => Task.CompletedTask,
                            CancellationToken.None
                        )
                ),
        ];
        await hangs.Task.WaitAsync(Guard);
        // The database that hangs does not hold the other tenant.
        Assert.Equal("b", await host.OwnerInAsync("b").WaitAsync(Guard));
        await impatient.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            first.WaitAsync(Guard)
        );
        hold.SetResult();
        await Task.WhenAll(others).WaitAsync(Guard);

        // One check of a, then the check of b and the read of its owner.
        Assert.Equal(3, fixture.Tenants.Opened);
    }

    [Fact]
    public async Task A_database_that_hangs_takes_one_thread_and_no_shutdown()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        using IHost host = fixture.Build();
        TenantCatalog catalog = host.Catalog();
        var databases = new TenantDatabases<TenantDb>(
            catalog,
            fixture.Use,
            host.Services,
            host.Services.GetRequiredService<
                ILogger<TenantDatabases<TenantDb>>
            >()
        )
        {
            CheckLimit = TimeSpan.FromMilliseconds(50),
        };
        TenantCatalogEntry entry = (
            await catalog.FindAsync("a", CancellationToken.None)
        )!;
        var hold = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        // It goes on after the cancellation of its token.
        fixture.Tenants.Before = (_, _) => hold.Task;

        // On a busy machine a check can end before its query starts.
        using var limit = new CancellationTokenSource(Guard);
        while (fixture.Tenants.Opened == 0)
        {
            await TimesOutAsync();
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
            await Task.Delay(10, limit.Token);
        }
        // The memory of the failure ended, but the first query still runs.
        await TimesOutAsync();
        Assert.Equal(1, fixture.Tenants.Opened);

        fixture.Tenants.Before = null;
        hold.SetResult();
        while (true)
        {
            try
            {
                await SettleAsync();
                break;
            }
            catch (TenantUnavailableException)
            {
                fixture.Clock.Advance(TimeSpan.FromMinutes(1));
                await Task.Delay(10, limit.Token);
                entry = (await catalog.FindAsync("a", CancellationToken.None))!;
            }
        }

        async Task TimesOutAsync() =>
            await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                SettleAsync().WaitAsync(Guard)
            );

        async Task SettleAsync() =>
            await databases.SettleAsync(
                entry,
                TenantDatabaseAccess.Application,
                CancellationToken.None
            );
    }

    [Fact]
    public async Task A_failed_connection_brings_the_new_credential()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        string good = fixture.Connections["a"];
        await fixture.ReplaceAsync("a", fixture.Unreachable());
        IHost host = await fixture.StartAsync();
        // Replaced on another node since this one read the catalog.
        await fixture.ReplaceAsync("a", good);
        long read = host.Catalog().Last!.Number;

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("a")
        );
        using var limit = new CancellationTokenSource(Guard);
        while (host.Catalog().Last!.Number == read)
        {
            await Task.Delay(10, limit.Token);
        }

        // Without the five seconds of the credential that failed.
        Assert.Equal("a", await host.OwnerInAsync("a"));
    }

    [Fact]
    public async Task A_connection_that_does_not_open_leaves_the_others_alone()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b",
            "c"
        );
        await fixture.ChangeAsync(async account =>
        {
            TenantApplicationConnectionRecord[] rows = await account
                .Set<TenantApplicationConnectionRecord>()
                .OrderBy(row => row.Index)
                .ToArrayAsync();
            // Copied from the row of another tenant, and none at all.
            rows[0].Sealed = rows[1].Sealed;
            account.Remove(rows[2]);
        });
        IHost host = await fixture.StartAsync();

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("a")
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("c")
        );
        Assert.Equal("b", await host.OwnerInAsync("b"));
        Assert.Equal(
            2,
            fixture.Logs.Count(item =>
                item.Text.Contains(": Credential (", StringComparison.Ordinal)
            )
        );
    }

    [Fact]
    public async Task Many_tenants_share_the_services_of_ef_core()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            [.. Enumerable.Range(0, 25).Select(tenant => $"t{tenant}")]
        );
        IHost host = await fixture.StartAsync();
        var sources = new HashSet<IModelSource>(
            ReferenceEqualityComparer.Instance
        );

        for (int tenant = 0; tenant < 25; tenant++)
        {
            await host.Scope()
                .RunAsync(
                    $"t{tenant}",
                    async cancellationToken =>
                    {
                        await using TenantDb database = await host.Databases()
                            .CreateDbContextAsync(cancellationToken);
                        Assert.Equal($"t{tenant}", await database.OwnerAsync());
                        sources.Add(database.GetService<IModelSource>());
                    },
                    CancellationToken.None
                );
        }

        Assert.Single(sources);
    }

    [Fact]
    public async Task Nothing_of_a_tenant_reaches_the_log_of_tasselli()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "secret-a"
        );
        await fixture.AddAsync("secret-b", identified: false);
        await fixture.AddAsync("secret-c", TenantState.Suspended);
        await fixture.AddAsync("secret-d");
        await fixture.ReplaceAsync("secret-d", fixture.Unreachable());
        IHost host = await fixture.StartAsync();

        await host.OwnerInAsync("secret-a");
        foreach (string tenant in new[] { "b", "c", "d", "none" })
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            TenantAccessException error =
                await Assert.ThrowsAnyAsync<TenantAccessException>(() =>
                    host.OwnerInAsync("secret-" + tenant)
                );
            Clean(error.ToString());
        }
        fixture.Account.Before = (_, _) =>
            throw new IOException("secret " + fixture.AccountConnection);
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.Router().IndexesAsync()
        );

        LogLine[] lines =
        [
            .. fixture.Logs.Where(line =>
                line.Category.StartsWith("Tasselli.", StringComparison.Ordinal)
            ),
        ];
        Assert.True(lines.Length >= 3);
        Assert.All(lines, line => Clean(line.Text));

        static void Clean(string text)
        {
            Assert.DoesNotContain("secret", text, StringComparison.Ordinal);
            Assert.DoesNotContain(
                "Data Source",
                text,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(".db", text, StringComparison.Ordinal);
        }
    }

    private static async Task SwappedAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "a",
            "b",
            "c"
        );
        // Each sealed for its own row: only the databases are the wrong ones.
        await fixture.ReplaceAsync("a", fixture.Connections["b"]);
        await fixture.ReplaceAsync("b", fixture.Connections["a"]);
        IHost host = await fixture.StartAsync();

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("a")
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("b")
        );
        Assert.Equal("c", await host.OwnerInAsync("c"));
        Assert.Equal(
            2,
            fixture.Logs.Count(item => item.Level == LogLevel.Critical)
        );
    }

    private static async Task RotationAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "a"
        );
        IHost host = await fixture.StartAsync();
        string rotated = fixture.Rotated("a");
        int stopped = 0;
        Task[] requests =
        [
            .. Enumerable
                .Range(0, 4)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        while (Volatile.Read(ref stopped) == 0)
                        {
                            Assert.Equal("a", await host.OwnerInAsync("a"));
                        }
                    })
                ),
        ];

        await host.Scope()
            .RunAsync(
                "a",
                async cancellationToken =>
                {
                    IDbContextFactory<TenantDb> databases = host.Databases();
                    await fixture.ReplaceAsync("a", rotated);
                    fixture.Tenants.Before = (opened, _) =>
                        opened == rotated
                            ? throw new IOException("not yet valid")
                            : Task.CompletedTask;
                    Interlocked.Exchange(ref stopped, 1);
                    await Task.WhenAll(requests);
                    await host.Catalog().ReadAsync(cancellationToken);

                    // The new one fails its check: the asynchronous call says
                    // so, the synchronous one stays on the last that passed.
                    await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                        databases.CreateDbContextAsync(cancellationToken)
                    );
                    await using (TenantDb old = databases.CreateDbContext())
                    {
                        Assert.Equal(
                            fixture.Connections["a"],
                            old.Database.GetConnectionString()
                        );
                    }

                    fixture.Tenants.Before = null;
                    fixture.Clock.Advance(TimeSpan.FromSeconds(6));
                    await using TenantDb renewed =
                        await databases.CreateDbContextAsync(cancellationToken);
                    Assert.Equal(
                        rotated,
                        renewed.Database.GetConnectionString()
                    );
                    Assert.Equal("a", await renewed.OwnerAsync());
                    await using TenantDb same = databases.CreateDbContext();
                    Assert.Equal(rotated, same.Database.GetConnectionString());
                },
                CancellationToken.None
            );

        // With requests running from one credential to the next.
        await fixture.ReplaceAsync("a", fixture.Connections["a"]);
        string[] owners = await Task.WhenAll(
            Enumerable
                .Range(0, 40)
                .Select(item =>
                    Task.Run(async () =>
                    {
                        if (item == 20)
                        {
                            await host.Catalog()
                                .ReadAsync(CancellationToken.None);
                        }
                        return await host.OwnerInAsync("a");
                    })
                )
        );
        Assert.All(owners, owner => Assert.Equal("a", owner));
    }

    // Counts the mismatches of the process.
    private sealed class Mismatches : IDisposable
    {
        private readonly MeterListener _listener = new();
        private long _count;

        public long Count => Interlocked.Read(ref _count);

        public bool Untagged { get; private set; } = true;

        public Mismatches()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Name == "tasselli.tenancy.identity_mismatch")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, tags, _) =>
                {
                    Interlocked.Add(ref _count, value);
                    Untagged &= tags.IsEmpty;
                }
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }
}
