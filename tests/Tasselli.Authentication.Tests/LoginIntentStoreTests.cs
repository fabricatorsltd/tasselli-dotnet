using System.Data.Common;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// EfOidcLoginIntentStore and EfExternalLoginIntentStore: one-use consumption,
// exact matching, expiry and purge on SQLite; the same with concurrent
// consumers on PostgreSQL; the DDL each provider generates.
public sealed class LoginIntentStoreTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    private static readonly ExternalProviderBinding Provider = new(
        new("tenant-a", "same"),
        "trusted-driver",
        "client-instance-a",
        "1",
        new string('f', 64)
    );

    [Fact]
    public async Task AnOidcIntentIsConsumedOnceAndOnlyByItsExactBinding()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfOidcLoginIntentStore<IntentContext>(db.Factory);
        OidcLoginIntent intent = OidcIntent("intent-a");
        await store.CreateAsync(intent, CancellationToken.None);

        // A mismatch consumes nothing, including a case variant that a
        // case-insensitive collation would match.
        foreach (
            (string id, string provider, string browser) in new[]
            {
                ("intent-a", "other", intent.BrowserBindingHash),
                ("intent-a", "google", "other-browser"),
                ("intent-a", "GOOGLE", intent.BrowserBindingHash),
                ("INTENT-A", "google", intent.BrowserBindingHash),
                ("intent-a", "google", new string('a', 64)),
            }
        )
        {
            Assert.Null(
                await store.TryConsumeAsync(
                    id,
                    provider,
                    browser,
                    Now,
                    CancellationToken.None
                )
            );
        }
        Assert.Null(
            await store.TryConsumeAsync(
                intent.Id,
                "google",
                intent.BrowserBindingHash,
                intent.CreatedAt.AddSeconds(-1),
                CancellationToken.None
            )
        );

        Assert.Equal(
            intent,
            await store.TryConsumeAsync(
                intent.Id,
                "google",
                intent.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
        Assert.Null(
            await store.TryConsumeAsync(
                intent.Id,
                "google",
                intent.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task AnExternalIntentMatchesTheWholeBindingBeforeItIsConsumed()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfExternalLoginIntentStore<IntentContext>(db.Factory);
        ExternalLoginIntent intent = ExternalIntent("intent-b");
        await store.CreateAsync(intent, CancellationToken.None);

        foreach (
            ExternalProviderBinding wrong in new[]
            {
                Provider with
                {
                    Key = new("tenant-b", "same"),
                },
                Provider with
                {
                    Key = new("TENANT-A", "same"),
                },
                Provider with
                {
                    Key = new("tenant-a", "other"),
                },
                Provider with
                {
                    DriverId = "other-driver",
                },
                Provider with
                {
                    ClientNamespace = "recreated-client",
                },
                Provider with
                {
                    Revision = "2",
                },
                Provider with
                {
                    Fingerprint = new string('e', 64),
                },
            }
        )
        {
            Assert.Null(
                await store.TryConsumeAsync(
                    intent.Id,
                    wrong,
                    intent.BrowserBindingHash,
                    Now,
                    CancellationToken.None
                )
            );
        }
        Assert.Null(
            await store.TryConsumeAsync(
                intent.Id,
                Provider,
                "other-browser",
                Now,
                CancellationToken.None
            )
        );

        Assert.Equal(
            intent,
            await store.TryConsumeAsync(
                intent.Id,
                Provider,
                intent.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
        Assert.Null(
            await store.TryConsumeAsync(
                intent.Id,
                Provider,
                intent.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task AnExpiredIntentIsNeverConsumedAndPurgeRemovesIt()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var oidc = new EfOidcLoginIntentStore<IntentContext>(db.Factory)
        {
            PurgeBatchSize = 1,
        };
        var external = new EfExternalLoginIntentStore<IntentContext>(db.Factory)
        {
            PurgeBatchSize = 1,
        };
        await oidc.CreateAsync(OidcIntent("oidc-1"), CancellationToken.None);
        await oidc.CreateAsync(OidcIntent("oidc-2"), CancellationToken.None);
        await external.CreateAsync(
            ExternalIntent("external-1"),
            CancellationToken.None
        );
        DateTimeOffset expiry = Now.AddMinutes(5);

        Assert.Null(
            await oidc.TryConsumeAsync(
                "oidc-1",
                "google",
                OidcIntent("oidc-1").BrowserBindingHash,
                expiry,
                CancellationToken.None
            )
        );
        Assert.Null(
            await external.TryConsumeAsync(
                "external-1",
                Provider,
                ExternalIntent("external-1").BrowserBindingHash,
                expiry,
                CancellationToken.None
            )
        );

        Assert.Equal(0, await oidc.PurgeAsync(expiry, CancellationToken.None));
        Assert.Equal(
            2,
            await oidc.PurgeAsync(expiry.AddTicks(1), CancellationToken.None)
        );
        Assert.Equal(
            1,
            await external.PurgeAsync(
                expiry.AddTicks(1),
                CancellationToken.None
            )
        );
        await using IntentContext context = db.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context.Set<OidcLoginIntentRecord>().CountAsync()
        );
        Assert.Equal(
            0,
            await context.Set<ExternalLoginIntentRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task AReauthenticationContextRoundTripsWithItsSubjectKey()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfExternalLoginIntentStore<IntentContext>(db.Factory);
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));
        ExternalLoginIntent intent = ExternalIntent("reauth") with
        {
            Context = new("product", OidcLoginPurpose.Reauthenticate, "/done")
            {
                Reauthentication = new(
                    subject,
                    Guid.NewGuid(),
                    new string('a', 64),
                    "https://issuer.example.test",
                    "external-subject",
                    new string('b', 64),
                    TimeSpan.FromMinutes(5)
                ),
            },
        };
        await store.CreateAsync(intent, CancellationToken.None);
        await using (IntentContext context = db.Factory.CreateDbContext())
        {
            ExternalLoginIntentRecord row = await context
                .Set<ExternalLoginIntentRecord>()
                .SingleAsync();
            Assert.Equal(
                AuthenticationRules.SubjectKey(subject),
                row.AccountKey
            );
            Assert.Null(row.ConsumedUtcTicks);
        }
        Assert.Equal(
            intent,
            await store.TryConsumeAsync(
                intent.Id,
                Provider,
                intent.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task AnOidcIntentWithAnInvalidFieldIsRefusedAtCreate()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfOidcLoginIntentStore<IntentContext>(db.Factory);
        OidcLoginIntent valid = OidcIntent("invalid");

        foreach (
            OidcLoginIntent invalid in new[]
            {
                valid with
                {
                    Id = new string('i', 65),
                },
                valid with
                {
                    BrowserBindingHash = new string('h', 129),
                },
                valid with
                {
                    ExpiresAt = valid.CreatedAt,
                },
                valid with
                {
                    ProviderId = new string('p', 65),
                },
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                store.CreateAsync(invalid, CancellationToken.None)
            );
        }
    }

    [Fact]
    public async Task AnExternalIntentWithAnInvalidFieldIsRefusedAtCreate()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfExternalLoginIntentStore<IntentContext>(db.Factory);
        ExternalLoginIntent valid = ExternalIntent("invalid");

        foreach (
            ExternalLoginIntent invalid in new[]
            {
                valid with
                {
                    Id = new string('i', 65),
                },
                valid with
                {
                    Provider = Provider with
                    {
                        Key = new(new string('t', 129), "same"),
                    },
                },
                valid with
                {
                    Provider = Provider with
                    {
                        Key = new("tenant-a", new string('p', 65)),
                    },
                },
                valid with
                {
                    Provider = Provider with { DriverId = new string('d', 65) },
                },
                valid with
                {
                    Provider = Provider with
                    {
                        ClientNamespace = new string('n', 129),
                    },
                },
                valid with
                {
                    Provider = Provider with
                    {
                        Revision = new string('r', 129),
                    },
                },
                valid with
                {
                    Provider = Provider with
                    {
                        Fingerprint = new string('f', 129),
                    },
                },
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                store.CreateAsync(invalid, CancellationToken.None)
            );
        }
    }

    // The guard is reachable only through a row CreateAsync would refuse.
    [Fact]
    public async Task AnInvalidIntentIdConsumesNothingEvenWhenItsRowExists()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        string id = new('i', 65);
        string context = JsonSerializer.Serialize(
            new OidcLoginContext("product", OidcLoginPurpose.Login, "/done")
        );
        await using (IntentContext setup = db.Factory.CreateDbContext())
        {
            setup.Add(
                new OidcLoginIntentRecord
                {
                    Id = id,
                    ProviderId = "google",
                    BrowserBindingHash = new string('A', 64),
                    CreatedUtcTicks = Now.AddMinutes(-1).UtcTicks,
                    ExpiresUtcTicks = Now.AddMinutes(5).UtcTicks,
                    Context = context,
                }
            );
            setup.Add(
                new ExternalLoginIntentRecord
                {
                    Id = id,
                    TenantId = Provider.Key.TenantId,
                    ProviderId = Provider.Key.ProviderId,
                    DriverId = Provider.DriverId,
                    ClientNamespace = Provider.ClientNamespace,
                    Revision = Provider.Revision,
                    Fingerprint = Provider.Fingerprint,
                    BrowserBindingHash = new string('c', 64),
                    CreatedUtcTicks = Now.AddMinutes(-1).UtcTicks,
                    ExpiresUtcTicks = Now.AddMinutes(5).UtcTicks,
                    Context = context,
                }
            );
            await setup.SaveChangesAsync();
        }

        Assert.Null(
            await new EfOidcLoginIntentStore<IntentContext>(
                db.Factory
            ).TryConsumeAsync(
                id,
                "google",
                new string('A', 64),
                Now,
                CancellationToken.None
            )
        );
        Assert.Null(
            await new EfExternalLoginIntentStore<IntentContext>(
                db.Factory
            ).TryConsumeAsync(
                id,
                Provider,
                new string('c', 64),
                Now,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task APurgeBatchShorterThanTheBatchSizeEndsThePurge()
    {
        var selects = new SelectCounter();
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        var factory = new IntentFactory(
            new DbContextOptionsBuilder<IntentContext>()
                .UseSqlite(connection)
                .AddInterceptors(selects)
                .Options
        );
        await using (IntentContext setup = factory.CreateDbContext())
        {
            await setup.Database.EnsureCreatedAsync();
        }
        var oidc = new EfOidcLoginIntentStore<IntentContext>(factory);
        var external = new EfExternalLoginIntentStore<IntentContext>(factory);
        await oidc.CreateAsync(OidcIntent("oidc-1"), CancellationToken.None);
        await oidc.CreateAsync(OidcIntent("oidc-2"), CancellationToken.None);
        await external.CreateAsync(
            ExternalIntent("external-1"),
            CancellationToken.None
        );
        DateTimeOffset after = Now.AddMinutes(6);

        int before = selects.Count;
        Assert.Equal(2, await oidc.PurgeAsync(after, CancellationToken.None));
        Assert.Equal(before + 1, selects.Count);
        before = selects.Count;
        Assert.Equal(
            1,
            await external.PurgeAsync(after, CancellationToken.None)
        );
        Assert.Equal(before + 1, selects.Count);
    }

    [Fact]
    public async Task AnOidcIntentIsConsumableFromTheInstantItWasCreated()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfOidcLoginIntentStore<IntentContext>(db.Factory);
        OidcLoginIntent intent = OidcIntent("intent-c");
        await store.CreateAsync(intent, CancellationToken.None);

        Assert.Equal(
            intent,
            await store.TryConsumeAsync(
                intent.Id,
                intent.ProviderId,
                intent.BrowserBindingHash,
                intent.CreatedAt,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task FieldsAtTheirMaximumLengthAreKept()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var oidc = new EfOidcLoginIntentStore<IntentContext>(db.Factory);
        var external = new EfExternalLoginIntentStore<IntentContext>(
            db.Factory
        );
        OidcLoginIntent longest = OidcIntent(new string('i', 64)) with
        {
            ProviderId = new string('p', 64),
        };
        ExternalLoginIntent tenant = ExternalIntent("intent-d") with
        {
            Provider = Provider with
            {
                Key = new(new string('t', 128), "same"),
            },
        };

        await oidc.CreateAsync(longest, CancellationToken.None);
        await external.CreateAsync(tenant, CancellationToken.None);

        Assert.Equal(
            longest,
            await oidc.TryConsumeAsync(
                longest.Id,
                longest.ProviderId,
                longest.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
        Assert.Equal(
            tenant,
            await external.TryConsumeAsync(
                tenant.Id,
                tenant.Provider,
                tenant.BrowserBindingHash,
                Now,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task AContextOfExactlyTheLimitIsKeptAndOneMoreIsRefused()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfOidcLoginIntentStore<IntentContext>(db.Factory);
        OidcLoginContext empty = new("product", OidcLoginPurpose.Login, "/");
        int padding = 4000 - JsonSerializer.Serialize(empty).Length;
        OidcLoginContext limit = empty with
        {
            ReturnPath = "/" + new string('a', padding),
        };
        Assert.Equal(4000, JsonSerializer.Serialize(limit).Length);

        await store.CreateAsync(
            OidcIntent("intent-e") with
            {
                Context = limit,
            },
            CancellationToken.None
        );
        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                store.CreateAsync(
                    OidcIntent("intent-f") with
                    {
                        Context = limit with
                        {
                            ReturnPath = limit.ReturnPath + "a",
                        },
                    },
                    CancellationToken.None
                )
        );
        Assert.Equal("The login intent context is too large.", error.Message);
    }

    [Fact]
    public async Task AnExternalPurgeKeepsAnIntentExpiringAtTheCutoffAndRunsEveryBatch()
    {
        await using Sqlite db = await Sqlite.StartAsync();
        var store = new EfExternalLoginIntentStore<IntentContext>(db.Factory)
        {
            PurgeBatchSize = 1,
        };
        await store.CreateAsync(
            ExternalIntent("external-1"),
            CancellationToken.None
        );
        await store.CreateAsync(
            ExternalIntent("external-2"),
            CancellationToken.None
        );
        DateTimeOffset expiry = Now.AddMinutes(5);

        Assert.Equal(0, await store.PurgeAsync(expiry, CancellationToken.None));
        Assert.Equal(
            2,
            await store.PurgeAsync(expiry.AddTicks(1), CancellationToken.None)
        );
    }

    [Fact]
    public void ThePurgeBatchSizeAcceptsOneThousandAndNoMore()
    {
        Assert.Equal(
            1000,
            new EfOidcLoginIntentStore<IntentContext>(
                new IntentFactory(Options("postgres"))
            )
            {
                PurgeBatchSize = 1000,
            }.PurgeBatchSize
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new EfExternalLoginIntentStore<IntentContext>(
                new IntentFactory(Options("postgres"))
            )
            {
                PurgeBatchSize = 1001,
            }
        );
    }

    [Fact]
    public void TheOidcRegistrationResolvesTheStoreOnTheContextFactory()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<IntentContext>>(
            new IntentFactory(Options("postgres"))
        );
        services.AddTasselliOidcLoginIntentStore<IntentContext>();
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();

        Assert.IsType<EfOidcLoginIntentStore<IntentContext>>(
            scope.ServiceProvider.GetRequiredService<IOidcLoginIntentStore>()
        );
    }

    [Fact]
    public async Task ConcurrentConsumersHaveOneWinnerOnSqlite()
    {
        var barrier = new ConsumeBarrier();
        await using Sqlite db = await Sqlite.StartAsync(file: true, barrier);
        await ConcurrentAsync(db.Factory, barrier);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ConcurrentConsumersOfTwoStoreInstancesHaveOneWinnerOnPostgres()
    {
        var barrier = new ConsumeBarrier();
        var options = new DbContextOptionsBuilder<IntentContext>();
        TestServer.Use(options, "login_intents");
        var factory = new IntentFactory(
            options.AddInterceptors(barrier).Options
        );
        try
        {
            await using (IntentContext setup = factory.CreateDbContext())
            {
                await setup.Database.EnsureCreatedAsync();
            }
            await ConcurrentAsync(factory, barrier);
        }
        finally
        {
            await using IntentContext cleanup = factory.CreateDbContext();
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    [Theory]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void GeneratedDdlHasTheStatedColumnsAndIndexes(string provider)
    {
        using var context = new IntentContext(Options(provider));
        IModel model = context.GetService<IDesignTimeModel>().Model;
        string sql = string.Join(
            "\n",
            context
                .GetService<IMigrationsSqlGenerator>()
                .Generate(
                    context
                        .GetService<IMigrationsModelDiffer>()
                        .GetDifferences(null, model.GetRelationalModel()),
                    model
                )
                .Select(command => command.CommandText)
        );
        (string q, string c, string text, string optional) =
            provider == "sqlserver"
                ? ("[", "]", "nvarchar", " NULL")
                : ("\"", "\"", "character varying", ",");

        foreach (
            string table in new[]
            {
                "authentication_oidc_login_intents",
                "authentication_external_login_intents",
            }
        )
        {
            Assert.Contains(
                provider == "sqlserver"
                    ? "CREATE TABLE [security].[" + table + "]"
                    : "CREATE TABLE security." + table + " (",
                sql
            );
            Assert.Contains("IX_" + table + "_ExpiresUtcTicks", sql);
            Assert.Contains("IX_" + table + "_AccountKey", sql);
        }
        Assert.Contains(q + "Id" + c + " " + text + "(64) NOT NULL", sql);
        Assert.Contains(
            q + "Context" + c + " " + text + "(4000) NOT NULL",
            sql
        );
        Assert.Contains(
            q + "TenantId" + c + " " + text + "(128) NOT NULL",
            sql
        );
        Assert.Contains(
            q + "Fingerprint" + c + " " + text + "(128) NOT NULL",
            sql
        );
        Assert.Contains(
            q + "AccountKey" + c + " " + text + "(64)" + optional,
            sql
        );
        Assert.Contains(q + "ConsumedUtcTicks" + c + " bigint" + optional, sql);
        Assert.DoesNotContain("CHECK", sql);
        Assert.DoesNotContain("FOREIGN KEY", sql);
    }

    // Two store instances and eight concurrent consumers of each intent.
    // The barrier holds every UPDATE until all eight reads matched the row,
    // so every consumer reaches the conditional UPDATE: exactly one gets the
    // intent, and the row stays consumed.
    private static async Task ConcurrentAsync(
        IDbContextFactory<IntentContext> factory,
        ConsumeBarrier barrier
    )
    {
        var firstOidc = new EfOidcLoginIntentStore<IntentContext>(factory);
        var secondOidc = new EfOidcLoginIntentStore<IntentContext>(factory);
        var firstExternal = new EfExternalLoginIntentStore<IntentContext>(
            factory
        );
        var secondExternal = new EfExternalLoginIntentStore<IntentContext>(
            factory
        );
        OidcLoginIntent oidc = OidcIntent("concurrent-oidc");
        ExternalLoginIntent external = ExternalIntent("concurrent-external");
        await firstOidc.CreateAsync(oidc, CancellationToken.None);
        await firstExternal.CreateAsync(external, CancellationToken.None);

        barrier.Arm(8);
        OidcLoginIntent?[] oidcResults = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(index =>
                    (index % 2 == 0 ? firstOidc : secondOidc).TryConsumeAsync(
                        oidc.Id,
                        "google",
                        oidc.BrowserBindingHash,
                        Now,
                        CancellationToken.None
                    )
                )
        );
        Assert.Equal(8, barrier.Updates);
        barrier.Arm(8);
        ExternalLoginIntent?[] externalResults = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(index =>
                    (
                        index % 2 == 0 ? firstExternal : secondExternal
                    ).TryConsumeAsync(
                        external.Id,
                        Provider,
                        external.BrowserBindingHash,
                        Now,
                        CancellationToken.None
                    )
                )
        );

        Assert.Equal(8, barrier.Updates);
        barrier.Disarm();
        Assert.Equal(
            oidc,
            Assert.Single(oidcResults, value => value is not null)
        );
        Assert.Equal(
            external,
            Assert.Single(externalResults, value => value is not null)
        );
        await using IntentContext context =
            await factory.CreateDbContextAsync();
        Assert.NotNull(
            (
                await context.Set<OidcLoginIntentRecord>().SingleAsync()
            ).ConsumedUtcTicks
        );
        Assert.NotNull(
            (
                await context.Set<ExternalLoginIntentRecord>().SingleAsync()
            ).ConsumedUtcTicks
        );
    }

    private static OidcLoginIntent OidcIntent(string id) =>
        new(
            id,
            "google",
            new string('A', 64),
            new("product", OidcLoginPurpose.Login, "/done"),
            Now.AddMinutes(-1),
            Now.AddMinutes(5)
        );

    private static ExternalLoginIntent ExternalIntent(string id) =>
        new(
            id,
            Provider,
            new string('c', 64),
            new("product", OidcLoginPurpose.Link, "/done"),
            Now.AddMinutes(-1),
            Now.AddMinutes(5)
        );

    private static DbContextOptions<IntentContext> Options(string provider)
    {
        var builder = new DbContextOptionsBuilder<IntentContext>();
        return provider == "postgres"
            ? builder
                .UseNpgsql("Host=postgres.invalid;Database=tasselli")
                .Options
            : builder
                .UseSqlServer(
                    "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                )
                .Options;
    }

    internal sealed class IntentContext(DbContextOptions<IntentContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new OidcLoginIntentConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new ExternalLoginIntentConfiguration("security")
            );
        }
    }

    internal sealed class IntentFactory(DbContextOptions<IntentContext> options)
        : IDbContextFactory<IntentContext>
    {
        public IntentContext CreateDbContext() => new(options);
    }

    private sealed class Sqlite : IAsyncDisposable
    {
        private readonly SqliteConnection? _connection;
        private readonly string? _path;

        public IntentFactory Factory { get; }

        private Sqlite(
            IntentFactory factory,
            SqliteConnection? connection,
            string? path
        )
        {
            Factory = factory;
            _connection = connection;
            _path = path;
        }

        // In memory by default; a file when concurrent connections must
        // contend for the same database.
        public static async Task<Sqlite> StartAsync(
            bool file = false,
            ConsumeBarrier? barrier = null
        )
        {
            Sqlite db;
            if (file)
            {
                string path = Path.Combine(
                    Path.GetTempPath(),
                    "tasselli-intents-" + Guid.NewGuid().ToString("N") + ".db"
                );
                db = new(
                    new IntentFactory(
                        new DbContextOptionsBuilder<IntentContext>()
                            .UseSqlite(
                                "Data Source="
                                    + path
                                    + ";Pooling=False;Default Timeout=30"
                            )
                            .AddInterceptors(barrier ?? new ConsumeBarrier())
                            .Options
                    ),
                    null,
                    path
                );
            }
            else
            {
                var connection = new SqliteConnection("Data Source=:memory:");
                await connection.OpenAsync();
                db = new(
                    new IntentFactory(
                        new DbContextOptionsBuilder<IntentContext>()
                            .UseSqlite(connection)
                            .Options
                    ),
                    connection,
                    null
                );
            }
            await using IntentContext context = db.Factory.CreateDbContext();
            await context.Database.EnsureCreatedAsync();
            return db;
        }

        public async ValueTask DisposeAsync()
        {
            if (_connection is not null)
            {
                await _connection.DisposeAsync();
            }
            if (_path is not null)
            {
                SqliteConnection.ClearAllPools();
                File.Delete(_path);
            }
        }
    }

    // Counts the SELECT statements the stores run.
    private sealed class SelectCounter : DbCommandInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command
                    .CommandText.TrimStart()
                    .StartsWith("SELECT", StringComparison.OrdinalIgnoreCase)
            )
            {
                Interlocked.Increment(ref _count);
            }
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    // Counts the consume reads of an armed round and holds each consume
    // UPDATE until the expected number of reads completed.
    private sealed class ConsumeBarrier : DbCommandInterceptor
    {
        private TaskCompletionSource? _reads;
        private int _expected;
        private int _seen;
        private int _updates;

        public int Updates => Volatile.Read(ref _updates);

        public void Arm(int expected)
        {
            _expected = expected;
            _seen = 0;
            _updates = 0;
            _reads = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public void Disarm() => _reads = null;

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            DbDataReader result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                _reads is { } reads
                && command
                    .CommandText.TrimStart()
                    .StartsWith("SELECT", StringComparison.OrdinalIgnoreCase)
                && Interlocked.Increment(ref _seen) == _expected
            )
            {
                reads.TrySetResult();
            }
            return await base.ReaderExecutedAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override async ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                _reads is { } reads
                && command
                    .CommandText.TrimStart()
                    .StartsWith("UPDATE", StringComparison.OrdinalIgnoreCase)
            )
            {
                Interlocked.Increment(ref _updates);
                await reads.Task.WaitAsync(
                    TimeSpan.FromSeconds(30),
                    cancellationToken
                );
            }
            return await base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }
}
