using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Infrastructure.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// The steps of the older refresh sessions and of the API keys, through their
// registrations: on SQLite, and on the test server with Category=Postgres.
public sealed class AccessRecoveryTests
{
    private static readonly DateTimeOffset Now =
        FakeRecoveryContext.RestorePoint.AddHours(1);

    [Fact]
    public async Task The_stores_of_the_package_register_one_step_each()
    {
        var services = new ServiceCollection();
        for (int twice = 0; twice < 2; twice++)
        {
            services.AddTasselliMailOutbox<AccessDb>(_ => { });
            services.AddTasselliNotifications<AccessDb>();
            AddStores(services);
        }

        services.AddSingleton(TimeProvider.System);
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        Assert.Equal(
            [
                "tasselli.api-keys",
                "tasselli.mail",
                "tasselli.mail.keys",
                "tasselli.notifications",
                "tasselli.refresh-sessions",
            ],
            scope
                .ServiceProvider.GetServices<IRecoveryStep>()
                .Select(step => step.Name)
                .Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public Task Rows_of_several_tenants_change_without_a_tenant() =>
        TenantsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Rows_of_several_tenants_change_on_the_server() =>
        TenantsAsync(server: true);

    [Fact]
    public Task Sessions_are_revoked_and_their_counters_raised_once() =>
        SessionsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Sessions_are_revoked_on_the_server() =>
        SessionsAsync(server: true);

    [Fact]
    public Task Sessions_stopped_between_two_pages_are_revoked_later() =>
        SessionPagesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Session_pages_go_on_on_the_server() =>
        SessionPagesAsync(server: true);

    [Fact]
    public Task A_page_whose_commit_was_lost_raises_nothing_again() =>
        LostCommitAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_lost_commit_raises_nothing_again_on_the_server() =>
        LostCommitAsync(server: true);

    [Fact]
    public async Task The_newest_refresh_session_and_the_pages_read_what_they_must()
    {
        const int Rows = 600;
        var sent = new SentCommands();
        await using Store store = await Store.CreateAsync(
            server: false,
            sent: sent
        );
        var user = Guid.NewGuid();
        await using (AccessDb database = store.Open())
        {
            database.Add(new UserSessionCounter(user));
            database.AddRange(
                Enumerable
                    .Range(0, Rows)
                    .Select(_ => Session(user, Now.AddDays(-1)))
            );
            await database.SaveChangesAsync();
        }
        sent.Queries.Clear();
        await store.NewestAsync("tasselli.refresh-sessions");
        Assert.Equal(600, Assert.Single(sent.Queries).Timeout);
        sent.Queries.Clear();

        await store.RunAsync(
            "tasselli.refresh-sessions",
            new FakeRecoveryContext()
        );

        // Two pages, the end of the table, and once more from its start.
        Assert.Equal(
            [false, true, true, false],
            sent.Queries.Select(query => query.Text.Contains("\"Id\" > @"))
        );
        // The last one passes every row that is done.
        Assert.All(sent.Queries, query => Assert.Equal(600, query.Timeout));
    }

    [Fact]
    public Task Named_api_keys_are_revoked_again() => KeysAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Named_api_keys_are_revoked_on_the_server() =>
        KeysAsync(server: true);

    [Fact]
    public Task Api_keys_stopped_between_two_pages_are_revoked_later() =>
        KeyPagesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Api_key_pages_go_on_on_the_server() =>
        KeyPagesAsync(server: true);

    private static async Task TenantsAsync(bool server)
    {
        await using Store store = await Store.CreateAsync(
            server,
            tenantRows: true
        );
        ApiKeyRecord key = Key("live", Now.AddDays(-1));
        await using (AccessDb database = store.Open())
        {
            database.AddRange(new ApiConsumer("consumer", "Consumer", []), key);
            foreach (string tenant in new[] { "one", "two" })
            {
                var mail = new MailOutboxRecord
                {
                    Id = Guid.NewGuid(),
                    State = MailOutboxState.Pending,
                    DueUtcTicks = Now.AddDays(-1).UtcTicks,
                };
                database.Add(mail);
                database.Entry(mail).Property("Tenant").CurrentValue = tenant;
            }
            await database.SaveChangesAsync();
        }

        // No tenant frame, as in the command of the recovery.
        RecoveryStepResult mails = await store.RunAsync(
            "tasselli.mail",
            new FakeRecoveryContext()
        );
        RecoveryStepResult keys = await store.RunAsync(
            "tasselli.api-keys",
            new FakeRecoveryContext { History = [new ApiKeyRevoked("live")] }
        );

        Assert.Equal(2, mails.Counts["held"]);
        Assert.Equal(1, keys.Counts["revoked"]);
        await using AccessDb check = store.Open();
        Assert.Equal(
            2,
            await check
                .Set<MailOutboxRecord>()
                .CountAsync(row => row.State == MailOutboxState.UnknownOutcome)
        );
        Assert.NotNull(
            (await check.Set<ApiKeyRecord>().SingleAsync()).RevokedUtc
        );
    }

    private static async Task SessionsAsync(bool server)
    {
        await using Store store = await Store.CreateAsync(server);
        var ada = Guid.NewGuid();
        var bob = Guid.NewGuid();
        var gone = Guid.NewGuid();
        await using (AccessDb database = store.Open())
        {
            database.AddRange(
                new UserSessionCounter(ada),
                new UserSessionCounter(bob),
                new UserSessionCounter(gone)
            );
            RefreshSessionRecord used = Session(ada, Now.AddDays(-2));
            used.TryMarkUsed(Now.AddDays(-1));
            RefreshSessionRecord revoked = Session(gone, Now.AddDays(-2));
            revoked.Revoke(Now.AddDays(-1));
            database.AddRange(
                used,
                Session(ada, Now.AddDays(-1)),
                Session(bob, Now.AddHours(-1)),
                revoked
            );
            await database.SaveChangesAsync();
        }

        RecoveryStepResult planned = await store.RunAsync(
            "tasselli.refresh-sessions",
            new FakeRecoveryContext { Apply = false }
        );
        RecoveryStepResult result = await store.RunAsync(
            "tasselli.refresh-sessions",
            new FakeRecoveryContext()
        );
        RecoveryStepResult again = await store.RunAsync(
            "tasselli.refresh-sessions",
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );

        Assert.Equal(RecoveryOutcome.WouldChange, planned.Outcome);
        Assert.Equal(3, planned.Counts["revoked"]);
        Assert.Equal(3, result.Counts["revoked"]);
        Assert.Equal(0, again.Counts["revoked"]);
        await using AccessDb check = store.Open();
        RefreshSessionRecord[] rows = await check
            .Set<RefreshSessionRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.All(rows, row => Assert.NotNull(row.RevokedUtc));
        Assert.Single(rows, row => row.RevokedUtc != Now);
        Dictionary<Guid, int> versions = await check
            .Set<UserSessionCounter>()
            .ToDictionaryAsync(row => row.UserId, row => row.Version);
        Assert.Equal(1, versions[ada]);
        Assert.Equal(1, versions[bob]);
        Assert.Equal(0, versions[gone]);
        Assert.Equal(
            Now.AddHours(-1),
            await store.NewestAsync("tasselli.refresh-sessions")
        );
    }

    private static async Task SessionPagesAsync(bool server)
    {
        const int Rows = 600;
        await using Store store = await Store.CreateAsync(server);
        var user = Guid.NewGuid();
        await using (AccessDb database = store.Open())
        {
            database.Add(new UserSessionCounter(user));
            database.AddRange(
                Enumerable
                    .Range(0, Rows)
                    .Select(_ => Session(user, Now.AddDays(-1)))
            );
            await database.SaveChangesAsync();
        }

        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            store.RunAsync(
                "tasselli.refresh-sessions",
                new FakeRecoveryContext { LoseLeaseAt = 2 }
            )
        );
        RecoveryStepResult result = await store.RunAsync(
            "tasselli.refresh-sessions",
            new FakeRecoveryContext()
        );

        Assert.Equal(Rows - 500, result.Counts["revoked"]);
        await using AccessDb check = store.Open();
        Assert.False(
            await check
                .Set<RefreshSessionRecord>()
                .AnyAsync(row => row.RevokedUtc == null)
        );
        // Once for each page that held a live row of the user.
        Assert.Equal(
            2,
            (await check.Set<UserSessionCounter>().SingleAsync()).Version
        );
    }

    private static async Task LostCommitAsync(bool server)
    {
        var commit = new FailingCommit();
        await using Store store = await Store.CreateAsync(server, commit);
        var user = Guid.NewGuid();
        await using (AccessDb database = store.Open())
        {
            database.AddRange(
                new UserSessionCounter(user),
                Session(user, Now.AddDays(-1))
            );
            await database.SaveChangesAsync();
        }
        commit.Arm(afterCommit: true);

        RecoveryStepResult result = await store.RunAsync(
            "tasselli.refresh-sessions",
            new FakeRecoveryContext()
        );

        Assert.False(commit.Armed);
        Assert.Equal(1, result.Counts["revoked"]);
        await using AccessDb check = store.Open();
        Assert.Equal(
            1,
            (await check.Set<UserSessionCounter>().SingleAsync()).Version
        );
    }

    private static async Task KeysAsync(bool server)
    {
        await using Store store = await Store.CreateAsync(server);
        ApiKeyRecord live = Key("live", Now.AddDays(-1));
        ApiKeyRecord revoked = Key("revoked", Now.AddDays(-1));
        revoked.Revoke(Now.AddHours(-1));
        // Created by a clock ahead of the one of the recovery.
        ApiKeyRecord ahead = Key("ahead", Now.AddMinutes(2));
        ApiKeyRecord other = Key("other", Now.AddDays(-1));
        await using (AccessDb database = store.Open())
        {
            database.AddRange(
                new ApiConsumer("consumer", "Consumer", []),
                live,
                revoked,
                ahead,
                other
            );
            await database.SaveChangesAsync();
        }
        RecoveryEvent[] history =
        [
            new ApiKeyRevoked("live"),
            new ApiKeyRevoked("live"),
            new ApiKeyRevoked("revoked"),
            new ApiKeyRevoked("ahead"),
            new ApiKeyRevoked("created-later"),
        ];

        RecoveryStepResult copy = await store.RunAsync(
            "tasselli.api-keys",
            new FakeRecoveryContext
            {
                History = history,
                Purpose = RecoveryPurpose.Copy,
            }
        );
        RecoveryStepResult planned = await store.RunAsync(
            "tasselli.api-keys",
            new FakeRecoveryContext { History = history, Apply = false }
        );
        RecoveryStepResult result = await store.RunAsync(
            "tasselli.api-keys",
            new FakeRecoveryContext { History = history }
        );
        RecoveryStepResult again = await store.RunAsync(
            "tasselli.api-keys",
            new FakeRecoveryContext { History = history }
        );

        Assert.Equal(0, copy.Counts["revoked"]);
        Assert.Equal(RecoveryOutcome.WouldChange, planned.Outcome);
        Assert.Equal(2, planned.Counts["revoked"]);
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(2, result.Counts["revoked"]);
        Assert.Equal(1, result.Counts["unknown"]);
        Assert.Equal(0, again.Counts["revoked"]);
        await using AccessDb check = store.Open();
        Dictionary<string, DateTimeOffset?> rows = await check
            .Set<ApiKeyRecord>()
            .ToDictionaryAsync(row => row.Id, row => row.RevokedUtc);
        Assert.Equal(Now, rows["live"]);
        Assert.Equal(Now.AddHours(-1), rows["revoked"]);
        Assert.Equal(Now.AddMinutes(2), rows["ahead"]);
        Assert.Null(rows["other"]);
    }

    private static async Task KeyPagesAsync(bool server)
    {
        const int Rows = 600;
        await using Store store = await Store.CreateAsync(server);
        ApiKeyRecord[] keys =
        [
            .. Enumerable
                .Range(0, Rows)
                .Select(index => Key("key-" + index, Now.AddDays(-1))),
        ];
        await using (AccessDb database = store.Open())
        {
            database.Add(new ApiConsumer("consumer", "Consumer", []));
            database.AddRange(keys);
            await database.SaveChangesAsync();
        }
        RecoveryEvent[] history =
        [
            .. keys.Select(key => new ApiKeyRevoked(key.Id)),
        ];

        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            store.RunAsync(
                "tasselli.api-keys",
                new FakeRecoveryContext { History = history, LoseLeaseAt = 2 }
            )
        );
        RecoveryStepResult result = await store.RunAsync(
            "tasselli.api-keys",
            new FakeRecoveryContext { History = history }
        );

        Assert.Equal(Rows - 500, result.Counts["revoked"]);
        await using AccessDb check = store.Open();
        Assert.False(
            await check
                .Set<ApiKeyRecord>()
                .AnyAsync(row => row.RevokedUtc == null)
        );
    }

    private static void AddStores(IServiceCollection services)
    {
        services.AddTasselliUserSessions<AccessDb>(
            database => database.Set<RefreshSessionRecord>(),
            database => database.Set<UserSessionCounter>()
        );
        services.AddTasselliApiKeys<AccessDb>(
            database => database.Set<ApiConsumer>(),
            database => database.Set<ApiKeyRecord>()
        );
    }

    private static RefreshSessionRecord Session(
        Guid user,
        DateTimeOffset created
    )
    {
        var id = Guid.NewGuid();
        return new(
            id.ToString("N"),
            user,
            id.ToString("N") + id.ToString("N"),
            Guid.NewGuid(),
            created,
            created.AddDays(30)
        );
    }

    private static ApiKeyRecord Key(string id, DateTimeOffset created)
    {
        string digest = Guid.NewGuid().ToString("N");
        return new(
            id,
            "consumer",
            digest + digest,
            "prefix",
            created,
            created.AddDays(30)
        );
    }

    private sealed class Store : IAsyncDisposable
    {
        private SqliteConnection? _connection;
        private ServiceProvider _services = null!;
        private bool _server;

        public static async Task<Store> CreateAsync(
            bool server,
            FailingCommit? commit = null,
            bool tenantRows = false,
            SentCommands? sent = null
        )
        {
            var store = new Store { _server = server };
            string? connection = null;
            if (server)
            {
                connection = TestServer.ConnectionString(
                    TestServer.NewDatabase("recovery")
                );
            }
            else
            {
                store._connection = new("Data Source=:memory:");
                await store._connection.OpenAsync();
            }
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(new TestClock(Now));
            services.AddDbContextFactory<AccessDb>(options =>
            {
                if (connection is not null)
                {
                    TestServer.UseConnection(options, connection);
                }
                else
                {
                    options.UseSqlite(store._connection!);
                }
                if (sent is not null)
                {
                    options.AddInterceptors(sent);
                }
                if (commit is not null)
                {
                    options
                        .AddInterceptors(commit)
                        .ReplaceService<IExecutionStrategyFactory, Retrying>();
                }
            });
            AddStores(services);
            services.AddTasselliMailOutbox<AccessDb>(_ => { });
            if (tenantRows)
            {
                services.AddTasselliTenantRows<AccessDb>();
            }
            store._services = services.BuildServiceProvider();
            await using AccessDb database = store.Open();
            await database.Database.EnsureCreatedAsync();
            // The check of the tenant rows accepts the context.
            foreach (
                IHostedLifecycleService check in store
                    ._services.GetServices<IHostedService>()
                    .OfType<IHostedLifecycleService>()
            )
            {
                await check.StartingAsync(default);
            }
            return store;
        }

        public AccessDb Open() =>
            _services
                .GetRequiredService<IDbContextFactory<AccessDb>>()
                .CreateDbContext();

        public async Task<RecoveryStepResult> RunAsync(
            string name,
            RecoveryContext run
        )
        {
            await using AsyncServiceScope scope = _services.CreateAsyncScope();
            return await Step(scope, name).RunAsync(run, default);
        }

        public async Task<DateTimeOffset?> NewestAsync(string name)
        {
            await using AsyncServiceScope scope = _services.CreateAsyncScope();
            return await Step(scope, name).NewestRowAsync(default);
        }

        public async ValueTask DisposeAsync()
        {
            if (_server)
            {
                await using AccessDb database = Open();
                await database.Database.EnsureDeletedAsync();
            }
            await _services.DisposeAsync();
            if (_connection is not null)
            {
                await _connection.DisposeAsync();
            }
        }

        private static IRecoveryStep Step(
            AsyncServiceScope scope,
            string name
        ) =>
            scope
                .ServiceProvider.GetServices<IRecoveryStep>()
                .Single(step => step.Name == name);
    }

    private sealed class Retrying(ExecutionStrategyDependencies dependencies)
        : IExecutionStrategyFactory
    {
        public IExecutionStrategy Create() =>
            new RetryingStrategy(dependencies);
    }
}

internal sealed class AccessDb(DbContextOptions<AccessDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new RefreshSessionRecordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new UserSessionCounterConfiguration());
        modelBuilder.ApplyConfiguration(new ApiConsumerConfiguration());
        modelBuilder.ApplyConfiguration(new ApiKeyRecordConfiguration());
        // A column of the product that says whose a mail is.
        modelBuilder.ApplyConfiguration(
            new MailOutboxConfiguration(customize: mail =>
                mail.Property<string?>("Tenant")
            )
        );
        if (
            Database.ProviderName!.EndsWith(".Sqlite", StringComparison.Ordinal)
        )
        {
            // SQLite cannot compare DateTimeOffset.
            foreach (
                IMutableProperty property in modelBuilder
                    .Model.GetEntityTypes()
                    .SelectMany(entity => entity.GetProperties())
            )
            {
                if (
                    property.ClrType == typeof(DateTimeOffset)
                    || property.ClrType == typeof(DateTimeOffset?)
                )
                {
                    property.SetValueConverter(
                        new ValueConverter<DateTimeOffset, long>(
                            value => value.UtcTicks,
                            value => new DateTimeOffset(value, TimeSpan.Zero)
                        )
                    );
                }
            }
        }
    }
}
