using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Webhooks;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A host with the webhook store on SQLite files or the test server. With two
// databases, scopes starting with "b/" live in database 1, with three the ones
// starting with "c/" in database 2, and every other scope in database 0, which
// is also the account database.
internal sealed class WebhookStoreFixture : IAsyncDisposable
{
    public const string Type = "invoice.paid";
    public const string OtherType = "invoice.voided";
    public const string DefaultUrl =
        "http://hooks.example.com:8080/in?token=abc";

    private static int _counter;

    private readonly bool _server;
    private readonly List<string> _files = [];
    private readonly Dictionary<short, Func<WebhookContext>> _openers = [];
    private readonly Dictionary<short, WebhookWorker> _workers = [];

    private readonly DataProtectionSecretProtector _protector = new(
        new EphemeralDataProtectionProvider()
    );

    private IHost? _host;

    public static DateTimeOffset Start { get; } =
        new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

    public TestClock Clock { get; } = new(Start);

    public WebhookTestReceiver Receiver { get; private set; } = null!;

    public WebhookTestNetwork Network { get; private set; } = null!;

    public FakeTenantRouter Router { get; private set; } = null!;

    // Set when the databases of the tenants sit behind the catalog router.
    public CatalogTenants<WebhookContext>? Catalog { get; private set; }

    public IServiceProvider Services => _host!.Services;

    public WebhookRuntime Runtime =>
        Services.GetRequiredService<WebhookRuntime>();

    public IWebhookPublisher Publisher =>
        Services.GetRequiredService<IWebhookPublisher>();

    public Dictionary<Guid, string> Secrets { get; } = [];

    private WebhookStoreFixture(bool server) => _server = server;

    public static async Task<WebhookStoreFixture> CreateAsync(
        bool server = false,
        int databases = 1,
        Action<WebhookOptions>? configure = null,
        Action<WebhookStoreOptions>? store = null,
        Action<IServiceCollection>? extra = null,
        IInterceptor[]? interceptors = null,
        bool retry = false,
        string[]? collapsing = null,
        bool catalog = false,
        bool groups = false,
        Func<DbContextOptions<WebhookContext>, short, WebhookContext>? context =
            null
    )
    {
        var fixture = new WebhookStoreFixture(server);
        for (short index = 0; index < databases; index++)
        {
            fixture._openers[index] = fixture.Database(
                index,
                interceptors,
                retry,
                groups,
                context
            );
            await using WebhookContext opened = fixture._openers[index]();
            await opened.Database.EnsureCreatedAsync();
        }
        fixture.Receiver = new WebhookTestReceiver(null);
        fixture.Network = new WebhookTestNetwork(fixture.Receiver);
        fixture.Network.Names["hooks.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
        ];
        // Reads the index off the contexts it opened, as a product router
        // would read the tenant tag it set.
        fixture.Router = new FakeTenantRouter([
            .. fixture._openers.Keys.Order(),
        ])
        {
            Scope = scope =>
                scope.StartsWith("missing/", StringComparison.Ordinal) ? null
                : TenantDatabaseOf(scope) is { } index && index < databases
                    ? index
                : (short)0,
            IndexOf = context =>
                new(context is WebhookContext tagged ? tagged.Index : null),
            Open = (database, _, _) =>
                ValueTask.FromResult<DbContext>(fixture.Open(database.Index)),
        };
        if (catalog)
        {
            await fixture.UseCatalogAsync();
        }
        fixture._host = fixture.BuildHost(configure, store, extra, collapsing);
        return fixture;
    }

    public async Task SuspendAsync(short index)
    {
        if (Catalog is { } catalog)
        {
            await catalog.SuspendAsync(index);
        }
        else
        {
            Router.Suspended.Add(index);
        }
    }

    public async Task ResumeAsync(short index)
    {
        if (Catalog is { } catalog)
        {
            await catalog.ResumeAsync(index);
        }
        else
        {
            Router.Suspended.Clear();
        }
    }

    // The tenant of one database cannot be used.
    public async Task BreakAsync(short index)
    {
        if (Catalog is { } catalog)
        {
            await catalog.BreakAsync(index);
        }
        else
        {
            Router.Unavailable.Add(index);
        }
    }

    // Another process over the same databases, clock, network and keys; the
    // caller disposes it.
    public IHost BuildHost(
        Action<WebhookOptions>? configure = null,
        Action<WebhookStoreOptions>? store = null,
        Action<IServiceCollection>? extra = null,
        string[]? collapsing = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddLogging();
        services.AddSingleton<ITenantDatabaseRouter>(Router);
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<ISecretProtector>(_protector);
        services.AddSingleton<IBinarySecretProtector>(_protector);
        services.AddSingleton<IWebhookHttpClientSource>(Network);
        services.AddSingleton<IWebhookNameResolver>(Network);
        services.AddTasselliWebhooks(
            webhooks =>
                webhooks
                    .Type(Type, type => Describe(type, "An invoice was paid."))
                    .Type(OtherType, type =>
                        Describe(type, "An invoice was voided.")
                    ),
            options =>
            {
                options.RequireHttps = false;
                options.AllowedPorts = [];
                configure?.Invoke(options);
            }
        );
        services.AddTasselliWebhookStore<WebhookContext>(store);
        extra?.Invoke(services);
        return builder.Build();

        void Describe(WebhookTypeBuilder type, string text)
        {
            type.Describe(text);
            if (collapsing?.Contains(type.Key) == true)
            {
                type.CollapsePending();
            }
        }
    }

    // The worker of a database; it keeps its round-robin position.
    public WebhookWorker Worker(short index = 0)
    {
        if (!_workers.TryGetValue(index, out WebhookWorker? worker))
        {
            worker = new WebhookWorker(Runtime, Router, new(index));
            _workers[index] = worker;
        }
        return worker;
    }

    public WebhookContext Open(short index = 0) => _openers[index]();

    // Fans the messages out, then claims and sends one batch.
    public async Task<(int Fanned, int Claimed)> PassAsync(short index = 0)
    {
        WebhookWorker worker = Worker(index);
        int fanned = await worker.FanOutAsync(default);
        int claimed = await worker.DispatchOnceAsync(default);
        return (fanned, claimed);
    }

    public async Task<Guid> SubscribeAsync(
        string scope = "tenant",
        string url = DefaultUrl,
        string[]? types = null,
        bool allTypes = true,
        WebhookSubscriptionState state = WebhookSubscriptionState.Enabled,
        DateTimeOffset? createdAt = null,
        short database = 0
    )
    {
        var id = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        string secret = StandardWebhookSigner.GenerateSecret();
        Secrets[id] = secret;
        long created = (createdAt ?? Clock.GetUtcNow()).UtcTicks;
        await using WebhookContext context = Open(database);
        context
            .Set<WebhookSubscriptionRecord>()
            .Add(
                new()
                {
                    Id = id,
                    Scope = scope,
                    Url = url,
                    Types = string.Join(' ', types ?? []),
                    AllTypes = allTypes,
                    State = state,
                    CreatedUtcTicks = created,
                    UrlChangedUtcTicks = created,
                    Version = 1,
                }
            );
        context
            .Set<WebhookSecretRecord>()
            .Add(
                new()
                {
                    Id = secretId,
                    SubscriptionId = id,
                    Scope = scope,
                    Protected = Runtime.Secrets.Protect(
                        WebhookProtection.Secret(
                            Runtime.Options.ProtectionAuthority,
                            database,
                            id,
                            secretId
                        ),
                        secret
                    ),
                    CreatedUtcTicks = created,
                }
            );
        await context.SaveChangesAsync();
        return id;
    }

    public async Task<WebhookPublishResult> PublishAsync(
        string scope = "tenant",
        string type = Type,
        string? sourceKey = null,
        string data = "{\"invoiceId\":42}",
        ImmutableArray<string> subjects = default
    )
    {
        using var document = JsonDocument.Parse(data);
        return await Publisher.PublishAndSaveAsync(
            new WebhookEvent(
                scope,
                type,
                document.RootElement.Clone(),
                sourceKey ?? "k" + Interlocked.Increment(ref _counter)
            )
            {
                SubjectKeys = subjects.IsDefault ? [] : subjects,
            }
        );
    }

    public async Task<T> ReadAsync<T>(
        Func<WebhookContext, Task<T>> read,
        short database = 0
    )
    {
        await using WebhookContext context = Open(database);
        return await read(context);
    }

    public Task<WebhookDeliveryRecord[]> DeliveriesAsync(short database = 0) =>
        ReadAsync(
            context =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .AsNoTracking()
                    .OrderBy(row => row.CreatedUtcTicks)
                    .ToArrayAsync(),
            database
        );

    public Task<WebhookSubscriptionRecord> SubscriptionAsync(
        Guid id,
        short database = 0
    ) =>
        ReadAsync(
            context =>
                context
                    .Set<WebhookSubscriptionRecord>()
                    .AsNoTracking()
                    .SingleAsync(row => row.Id == id),
            database
        );

    public async ValueTask DisposeAsync()
    {
        _host?.Dispose();
        Receiver.Dispose();
        if (Catalog is { } catalog)
        {
            await catalog.DisposeAsync();
        }
        if (_server)
        {
            foreach (Func<WebhookContext> open in _openers.Values)
            {
                await using WebhookContext context = open();
                await context.Database.EnsureDeletedAsync();
            }
        }
        foreach (string file in _files)
        {
            foreach (
                string path in new[] { file, file + "-wal", file + "-shm" }
            )
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
        }
    }

    private static short? TenantDatabaseOf(string scope) =>
        scope.StartsWith("b/", StringComparison.Ordinal) ? (short)1
        : scope.StartsWith("c/", StringComparison.Ordinal) ? (short)2
        : null;

    // Database 0 stays the one of the fixture, in the place of the account
    // database; the scopes of database 1 are those of its tenant.
    private async Task UseCatalogAsync()
    {
        Catalog = await CatalogTenants<WebhookContext>.CreateAsync(
            _server,
            _openers
                .Where(pair => pair.Key != 0)
                .ToDictionary(pair => pair.Key, pair => pair.Value),
            scope => TenantDatabaseOf(scope) is { } index ? "t" + index : null
        );
        ITenantDatabaseRouter router = Catalog.Router;
        Func<string, short?> scopes = Router.Scope!;
        Router = new FakeTenantRouter(router)
        {
            Scope = scope =>
                TenantDatabaseOf(scope) is not null
                    ? router
                        .ForScopeAsync(scope, default)
                        .AsTask()
                        .GetAwaiter()
                        .GetResult()
                        ?.Index
                    : scopes(scope),
            Running = () => Catalog.Running,
            IndexOf = context =>
                context is WebhookContext { Index: { } index }
                    ? new(index)
                    : router.IndexOfAsync(context, default),
            Open = (database, access, cancellationToken) =>
                database.Index == 0
                    ? ValueTask.FromResult<DbContext>(Open(0))
                    : router.OpenAsync(database, access, cancellationToken),
        };
    }

    private Func<WebhookContext> Database(
        short index,
        IInterceptor[]? interceptors,
        bool retry,
        bool groups,
        Func<DbContextOptions<WebhookContext>, short, WebhookContext>? context
    )
    {
        DbContextOptions<WebhookContext> options;
        if (_server)
        {
            var builder = new DbContextOptionsBuilder<WebhookContext>();
            TestServer.UseConnection(
                builder,
                TestServer.ConnectionString(TestServer.NewDatabase("webhooks")),
                retry
            );
            options = builder.Options;
        }
        else
        {
            string path = Path.Combine(
                Path.GetTempPath(),
                "tasselli-webhooks-" + Guid.NewGuid().ToString("N") + ".db"
            );
            _files.Add(path);
            options = new DbContextOptionsBuilder<WebhookContext>()
                .UseSqlite("Data Source=" + path + ";Pooling=False", sqlite =>
                {
                    if (retry)
                    {
                        sqlite.ExecutionStrategy(
                            dependencies => new RetryingStrategy(dependencies)
                        );
                    }
                })
                .Options;
        }
        if (interceptors is not null)
        {
            options = new DbContextOptionsBuilder<WebhookContext>(options)
                .AddInterceptors(interceptors)
                .Options;
        }
        return groups ? () => new GroupedContext(options, index)
            : context is not null ? () => context(options, index)
            : () => new WebhookContext(options, index);
    }

    // The context of the fixture; the host's own contexts get the hint
    // interceptor through the registered forwarder.
    internal class WebhookContext(
        DbContextOptions<WebhookContext> options,
        short? index
    ) : DbContext(options)
    {
        public short? Index { get; } = index;

        // The constructor of the catalog router, which sets no tag.
        [ActivatorUtilitiesConstructor]
        public WebhookContext(DbContextOptions<WebhookContext> options)
            : this(options, null) { }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliWebhooks();
            // For the databases of the tenants behind the catalog router.
            modelBuilder.ApplyTasselliTenantIdentity();
        }
    }

    // The same tables and the one of the scope groups.
    internal sealed class GroupedContext(
        DbContextOptions<WebhookContext> options,
        short? index
    ) : WebhookContext(options, index)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliWebhookGroups();
        }
    }
}
