using System.Collections.Concurrent;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Tasselli.Application.Security.Secrets;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A database of its own with the scripts of "Row-level security on PostgreSQL"
// in docs/content/outbound-webhooks.md applied, and the two processes the guide
// describes: the application as webhook_app and the delivery as
// webhook_dispatcher. The roles log in with a password, so no session has the
// rights of the test server's own user.
internal sealed class WebhookRowLevelSecurityFixture : IAsyncDisposable
{
    public const string ScopeA = "tenant-a";
    public const string ScopeB = "tenant-b";
    public const string Type = "invoice.paid";

    private readonly string _database = TestServer.NewDatabase("webhook_rls");
    private readonly string _suffix = Guid.NewGuid().ToString("N")[..12];
    private readonly string _password = Guid.NewGuid().ToString("N");
    private readonly ConcurrentQueue<string> _failures = new();
    private readonly WebhookTestNetwork _network;
    private readonly DataProtectionSecretProtector _protector = new(
        new EphemeralDataProtectionProvider()
    );

    private IHost? _application;
    private IHost? _delivery;
    private int _keys;

    public TestClock Clock { get; } =
        new(new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero));

    public WebhookTestReceiver Receiver { get; } = new(null);

    public IServiceProvider Application => _application!.Services;

    public IServiceProvider Delivery => _delivery!.Services;

    public IWebhookSubscriptions Subscriptions =>
        Application.GetRequiredService<IWebhookSubscriptions>();

    public string AppRole => "webhook_app_" + _suffix;

    public string DispatcherRole => "webhook_dispatcher_" + _suffix;

    public string ReceiverRole => "webhook_receiver_" + _suffix;

    // The commands the database refused, for the message of a failed test.
    public string Failures =>
        _failures.IsEmpty
            ? "No command failed."
            : "Failed commands:\n" + string.Join("\n", _failures);

    private string Owner =>
        TestServer.ConnectionString(_database, pooling: false);

    private WebhookRowLevelSecurityFixture() => _network = new(Receiver);

    public static async Task<WebhookRowLevelSecurityFixture> CreateAsync()
    {
        var fixture = new WebhookRowLevelSecurityFixture();
        try
        {
            await fixture.PrepareAsync();
            return fixture;
        }
        catch
        {
            await fixture.DisposeAsync();
            throw;
        }
    }

    // The fenced sql block after a sentence of the guide, so the
    // documentation and the tests cannot drift apart.
    public static string Script(string sentence)
    {
        string text = File.ReadAllText(
            Path.Combine(Root(), "docs", "content", "outbound-webhooks.md")
        );
        int section = text.IndexOf(sentence, StringComparison.Ordinal);
        Assert.True(section >= 0, "The guide has no sentence: " + sentence);
        int start = text.IndexOf("```sql\n", section, StringComparison.Ordinal);
        Assert.True(start >= 0, "The guide has no script after: " + sentence);
        int end = text.IndexOf("\n```", start + 7, StringComparison.Ordinal);
        return text[(start + 7)..end];
    }

    public static string TablesScript() =>
        Script("PostgreSQL row-level security for the webhook\ntables:");

    public static string GroupsScript() =>
        Script("PostgreSQL row-level security for the webhook scope groups:");

    public static string ReceiptsScript() =>
        Script("PostgreSQL row-level security for the webhook receipts:");

    public string ConnectionString(
        string role,
        Action<NpgsqlConnectionStringBuilder>? change = null
    )
    {
        var builder = new NpgsqlConnectionStringBuilder(
            TestServer.ConnectionString(_database, errorDetail: true)
        )
        {
            Username = role,
            Password = _password,
        };
        change?.Invoke(builder);
        return builder.ConnectionString;
    }

    // A context of the application process, with the guide's interceptor.
    public RlsContext OpenApplication() =>
        Application
            .GetRequiredService<IDbContextFactory<RlsContext>>()
            .CreateDbContext();

    // A context of the delivery process, which sees every scope.
    public RlsContext OpenDelivery() =>
        Delivery
            .GetRequiredService<IDbContextFactory<RlsContext>>()
            .CreateDbContext();

    public async Task<T> SeenByDispatcherAsync<T>(
        Func<RlsContext, Task<T>> read
    )
    {
        await using RlsContext context = OpenDelivery();
        return await read(context);
    }

    public WebhookEvent Event(string scope, params string[] subjects) =>
        new(
            scope,
            Type,
            JsonSerializer.SerializeToElement(new { invoiceId = 42 }),
            "key-" + Interlocked.Increment(ref _keys)
        )
        {
            SubjectKeys = [.. subjects],
        };

    public static string SubjectOf(string scope) => "account-of-" + scope;

    public static WebhookSubscriptionRequest Request(string scope) =>
        new(new Uri("http://hooks.example.com:8080/" + scope), [Type]);

    // A group, a subscription and one published message for each scope, each
    // under its own scope, through the services of the application.
    public async Task<(Guid A, Guid B)> SeedAsync()
    {
        var ids = new List<Guid>();
        foreach (string scope in new[] { ScopeA, ScopeB })
        {
            WebhookScopeInterceptor.Scope = scope;
            (WebhookSubscription created, _) = await Subscriptions.CreateAsync(
                scope,
                Request(scope),
                default
            );
            ids.Add(created.Id);
            await Application
                .GetRequiredService<IWebhookScopeGroups>()
                .SetAsync(scope, "account", default);
            await Application
                .GetRequiredService<IWebhookPublisher>()
                .PublishAndSaveAsync(Event(scope, SubjectOf(scope)));
        }
        WebhookScopeInterceptor.Scope = null;
        return (ids[0], ids[1]);
    }

    // Passes of the delivery process, maintenance included when it is due,
    // until one finds no work.
    public async Task PassAsync()
    {
        WebhookDispatcher dispatcher =
            Delivery.GetRequiredService<WebhookDispatcher>();
        for (int pass = 0; pass < 20; pass++)
        {
            bool worked = await dispatcher.PassAsync(
                new TenantDatabase(0),
                default
            );
            await dispatcher.DrainAsync();
            if (!worked)
            {
                return;
            }
        }
        Assert.Fail("The dispatcher still finds work after 20 passes.");
    }

    public async ValueTask DisposeAsync()
    {
        WebhookScopeInterceptor.Scope = null;
        _application?.Dispose();
        _delivery?.Dispose();
        Receiver.Dispose();
        await using var connection = new NpgsqlConnection(
            TestServer.ConnectionString("postgres", pooling: false)
        );
        await connection.OpenAsync();
        // The pooled sessions of the roles end with the database.
        await RunAsync(
            connection,
            $"DROP DATABASE IF EXISTS \"{_database}\" WITH (FORCE)"
        );
        foreach (string role in new[] { AppRole, DispatcherRole, ReceiverRole })
        {
            await RunAsync(connection, $"DROP ROLE IF EXISTS {role}");
        }
    }

    [SuppressMessage(
        "Security",
        "CA2100",
        Justification = "The documented scripts and generated names; tests may run SQL."
    )]
    private static async Task RunAsync(NpgsqlConnection connection, string sql)
    {
        await using NpgsqlCommand command = connection.CreateCommand();
        command.CommandText = sql;
        try
        {
            await command.ExecuteNonQueryAsync();
        }
        catch (PostgresException error)
        {
            // Npgsql sends one statement at a time: the position is in the
            // refused statement, not in the script.
            Assert.Fail(
                $"SQL refused with {error.SqlState} {error.MessageText} at character {error.Position} of its statement, in the script that starts with: {sql.Split('\n')[0]}"
            );
        }
    }

    private async Task PrepareAsync()
    {
        _network.Names["hooks.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
        ];
        var options = new DbContextOptionsBuilder<RlsContext>();
        options.UseNpgsql(Owner);
        await using (var context = new RlsContext(options.Options))
        {
            await context.Database.EnsureCreatedAsync();
        }
        await using (var connection = new NpgsqlConnection(Owner))
        {
            await connection.OpenAsync();
            foreach (
                string script in new[]
                {
                    TablesScript(),
                    GroupsScript(),
                    ReceiptsScript(),
                    // What the guide leaves to the host: the passwords and the
                    // rights on the product's own tables.
                    """
                        ALTER ROLE webhook_app PASSWORD 'secret';
                        ALTER ROLE webhook_dispatcher PASSWORD 'secret';
                        ALTER ROLE webhook_receiver PASSWORD 'secret';
                        GRANT USAGE ON SCHEMA shop TO webhook_app;
                        GRANT SELECT, INSERT ON shop.invoices TO webhook_app;
                        """.Replace(
                        "secret",
                        _password,
                        StringComparison.Ordinal
                    ),
                }
            )
            {
                await RunAsync(
                    connection,
                    script
                        .Replace(
                            "webhook_app",
                            AppRole,
                            StringComparison.Ordinal
                        )
                        .Replace(
                            "webhook_dispatcher",
                            DispatcherRole,
                            StringComparison.Ordinal
                        )
                        .Replace(
                            "webhook_receiver",
                            ReceiverRole,
                            StringComparison.Ordinal
                        )
                );
            }
        }
        _application = Build(AppRole, new WebhookScopeInterceptor(), store =>
            store.Dispatch = false
        );
        _delivery = Build(DispatcherRole, null, null);
        // The start checks of the application; its dispatcher is off.
        await _application.StartAsync();
    }

    private IHost Build(
        string role,
        WebhookScopeInterceptor? scope,
        Action<WebhookStoreOptions>? store
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddLogging();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<ISecretProtector>(_protector);
        services.AddSingleton<IBinarySecretProtector>(_protector);
        services.AddSingleton<IWebhookHttpClientSource>(_network);
        services.AddSingleton<IWebhookNameResolver>(_network);
        services.AddDbContextFactory<RlsContext>(options =>
        {
            options.UseNpgsql(ConnectionString(role));
            options.AddInterceptors(new FailedCommands(role, _failures));
            if (scope is not null)
            {
                options.AddInterceptors(scope);
            }
        });
        services.AddTasselliSingleTenantDatabase<RlsContext>();
        services.AddTasselliWebhooks(
            webhooks =>
                webhooks.Type(Type, type =>
                    type.Describe("An invoice was paid.")
                ),
            options =>
            {
                options.RequireHttps = false;
                options.AllowedPorts = [];
                options.PerGroupInFlight = 5;
            }
        );
        services.AddTasselliWebhookStore<RlsContext>(store);
        return builder.Build();
    }

    private static string Root()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Repository root not found.");
    }

    // The webhook tables in the schema of the guide and one product table.
    internal sealed class RlsContext(DbContextOptions<RlsContext> options)
        : DbContext(options)
    {
        public DbSet<Invoice> Invoices => Set<Invoice>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliWebhooks("webhooks");
            modelBuilder.ApplyTasselliWebhookGroups("webhooks");
            modelBuilder.ApplyTasselliWebhookReceipts("webhooks");
            modelBuilder.Entity<Invoice>().ToTable("invoices", "shop");
        }
    }

    internal sealed class ReceiptsContext(
        DbContextOptions<ReceiptsContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliWebhookReceipts("webhooks");
    }

    internal sealed class Invoice
    {
        public Guid Id { get; set; }
    }

    // The interceptor of the guide.
    internal sealed class WebhookScopeInterceptor : DbConnectionInterceptor
    {
        private static readonly AsyncLocal<string?> Ambient = new();

        public static string? Scope
        {
            get => Ambient.Value;
            set => Ambient.Value = value;
        }

        public override void ConnectionOpened(
            DbConnection connection,
            ConnectionEndEventData eventData
        )
        {
            using DbCommand command = SetScope(connection);
            command.ExecuteNonQuery();
        }

        public override async Task ConnectionOpenedAsync(
            DbConnection connection,
            ConnectionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            await using DbCommand command = SetScope(connection);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static DbCommand SetScope(DbConnection connection)
        {
            DbCommand command = connection.CreateCommand();
            command.CommandText =
                "SELECT set_config('app.webhook_scope', @scope, false)";
            DbParameter scope = command.CreateParameter();
            scope.ParameterName = "scope";
            scope.Value = Scope ?? "";
            command.Parameters.Add(scope);
            return command;
        }
    }

    private sealed class FailedCommands(
        string role,
        ConcurrentQueue<string> failures
    ) : DbCommandInterceptor
    {
        public override Task CommandFailedAsync(
            DbCommand command,
            CommandErrorEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            failures.Enqueue(
                $"{role}: {eventData.Exception.Message} in {command.CommandText}"
            );
            return Task.CompletedTask;
        }
    }
}
