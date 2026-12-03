using System.Runtime.CompilerServices;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Kernel.Common;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// A host with the notification store on SQLite files or the test server.
// Two "tenant" databases (index 1 and 2) and an account database (index 0)
// whose context type differs from the tenant context type; scopes starting
// with "b/" live in database 2, every other product scope in database 1.
// With tenants off, one database (index 0) holds everything.
internal sealed class NotificationStoreFixture : IAsyncDisposable
{
    public const string TicketType = "helpdesk.ticket.assigned";
    public const string MailType = "helpdesk.ticket.closed";
    public const string QuietType = "helpdesk.ticket.watched";
    public const string MandatoryType = "helpdesk.ticket.escalated";
    public const string App = "helpdesk";
    public const string SecurityType = "tasselli.security.test";

    private readonly bool _server;
    private readonly List<string> _files = [];
    private readonly Dictionary<short, Func<DbContext>> _openers = [];

    private IHost? _host;
    private IServiceScope? _scope;

    public FakeCatalog Catalog { get; } = new();

    public FakeAccess Access { get; } = new();

    public FakeDirectory Directory { get; } = new();

    public FakeLimiter Limiter { get; } = new();

    public ManualClock Clock { get; } = new();

    public int Opened => ((TestRouter)Router).Opened;

    public Dictionary<string, string?> CatalogTenants { get; } = [];

    public IServiceProvider Services { get; private set; } = null!;

    public ITenantDatabaseRouter Router { get; private set; } = null!;

    public bool Tenants { get; private set; }

    public INotificationInbox Inbox =>
        Services.GetRequiredService<INotificationInbox>();

    public INotificationWriter Writer =>
        Services.GetRequiredService<INotificationWriter>();

    private NotificationStoreFixture(bool server) => _server = server;

    public static async Task<NotificationStoreFixture> CreateAsync(
        bool server = false,
        bool tenants = false,
        Action<NotificationOptions>? configure = null,
        bool limiter = false
    )
    {
        var fixture = new NotificationStoreFixture(server)
        {
            Tenants = tenants,
        };
        fixture.Catalog.SetDefaults();
        if (tenants)
        {
            fixture._openers[0] = fixture.Database<AccountStoreContext>(
                options => new AccountStoreContext(options)
            );
            fixture._openers[1] = fixture.Database<TenantStoreContext>(
                options => new TenantStoreContext(options)
            );
            fixture._openers[2] = fixture.Database<TenantStoreContext>(
                options => new TenantStoreContext(options)
            );
        }
        else
        {
            fixture._openers[0] = fixture.Database<TenantStoreContext>(
                options => new TenantStoreContext(options)
            );
        }
        foreach (Func<DbContext> open in fixture._openers.Values)
        {
            await using DbContext context = open();
            await context.Database.EnsureCreatedAsync();
        }
        fixture.Router = tenants
            ? new TestRouter(fixture)
            : new TestRouter(fixture, single: true);
        fixture._host = fixture.Build(configure, limiter);
        fixture._scope = fixture._host.Services.CreateScope();
        fixture.Services = fixture._scope.ServiceProvider;
        return fixture;
    }

    public IHost Build(
        Action<NotificationOptions>? configure = null,
        bool limiter = false
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        AddServices(builder.Services, configure, limiter);
        return builder.Build();
    }

    // The fixture's store, ports and types, for hosts the tests build.
    public void AddServices(
        IServiceCollection services,
        Action<NotificationOptions>? configure = null,
        bool limiter = false
    )
    {
        services.AddLogging();
        services.AddSingleton(Router);
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<ITranslationCatalogSource>(Catalog);
        services.AddSingleton<IInboxAccess>(Access);
        services.AddSingleton<IInboxRecipientDirectory>(Directory);
        services.AddSingleton<IInboxCatalogScope>(
            new FakeCatalogScope(CatalogTenants)
        );
        if (limiter)
        {
            services.AddSingleton<IActionLimiter>(Limiter);
        }
        services.AddTasselliNotificationTypes(types =>
            types
                .Add(TicketType, type =>
                    type.Catalog(App, "assigned.title", "assigned.text")
                        .Allow(InboxChannel.InApp, InboxChannel.Mail)
                        .Sample(Json("""{"name":"Ada"}"""))
                )
                .Add(MailType, type =>
                    type.Catalog(App, "closed.title", "closed.text")
                        .Allow(InboxChannel.Mail)
                )
                .Add(QuietType, type =>
                    type.Catalog(App, "closed.title", "closed.text")
                        .Defaults(InboxSetting.Off, InboxSetting.Off)
                        .Allow(InboxChannel.InApp, InboxChannel.Mail)
                )
                .Add(MandatoryType, type =>
                    type.Catalog(App, "closed.title", "closed.text")
                        .Allow(InboxChannel.InApp, InboxChannel.Mail)
                        .Mandatory()
                )
                .Grant(App, "helpdesk.")
                .AddTasselli(SecurityType, type =>
                    type.Catalog(App, "security.title", "security.text")
                        .Mandatory()
                )
                .GrantTasselli("tasselli")
        );
        services.AddTasselliNotifications<TenantStoreContext>(options =>
        {
            options.Locales = ["en", "it", "it-CH", "de"];
            options.DefaultLocale = "en";
            configure?.Invoke(options);
        });
    }

    public DbContext Open(short index) => _openers[index]();

    public static AuthenticationSubject Subject(int number) =>
        new("tests", new Guid(number, 0, 0, new byte[8]));

    public static InboxPublication Publication(
        string scope,
        string source,
        InboxAudience? audience = null,
        string type = TicketType
    ) =>
        new(
            scope,
            App,
            type,
            audience ?? InboxAudience.ForSubject(Subject(1)),
            source
        )
        {
            Params = Json("""{"name":"Ada"}"""),
        };

    public static System.Text.Json.JsonElement Json(string value) =>
        System.Text.Json.JsonDocument.Parse(value).RootElement.Clone();

    // Publishes and saves through the writer on the scope's database.
    public async Task<InboxPublishResult> PublishAsync(
        InboxPublication publication
    )
    {
        short index = Tenants
            ? publication.Scope.StartsWith("b/", StringComparison.Ordinal)
                ? (short)2
                : publication.Scope == NotificationKeys.AccountScope
                    ? (short)0
                    : (short)1
            : (short)0;
        await using DbContext context = Open(index);
        InboxPublishResult result = await Writer.PublishAsync(
            publication,
            context
        );
        await context.SaveChangesAsync();
        return result;
    }

    public async Task<int> CountAsync<T>(short index = 0)
        where T : class
    {
        await using DbContext context = Open(index);
        return await context.Set<T>().CountAsync();
    }

    public async ValueTask DisposeAsync()
    {
        _scope?.Dispose();
        _host?.Dispose();
        if (_server)
        {
            foreach (Func<DbContext> open in _openers.Values)
            {
                await using DbContext context = open();
                await context.Database.EnsureDeletedAsync();
            }
        }
        foreach (string file in _files)
        {
            File.Delete(file);
        }
    }

    private Func<DbContext> Database<T>(Func<DbContextOptions<T>, T> create)
        where T : DbContext
    {
        DbContextOptions<T> options;
        if (_server)
        {
            options = TestServer.Options<T>(
                TestServer.ConnectionString(TestServer.NewDatabase("notify"))
            );
        }
        else
        {
            string path = Path.Combine(
                Path.GetTempPath(),
                "tasselli-notify-" + Guid.NewGuid().ToString("N") + ".db"
            );
            _files.Add(path);
            options = new DbContextOptionsBuilder<T>()
                .UseSqlite("Data Source=" + path + ";Pooling=False")
                .Options;
        }
        return () => create(options);
    }

    internal sealed class TenantStoreContext(
        DbContextOptions<TenantStoreContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotifications();
    }

    internal sealed class AccountStoreContext(
        DbContextOptions<AccountStoreContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotifications();
    }

    // Knows each context it opened by reference, as a product router would
    // know the tenant tag it set.
    internal sealed class TestRouter(
        NotificationStoreFixture fixture,
        bool single = false
    ) : ITenantDatabaseRouter
    {
        private readonly ConditionalWeakTable<DbContext, object> _opened = [];
        private int _count;

        public int Opened => _count;

        public TenantDatabase AccountDatabase { get; } = new(0);

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<TenantDatabase?>(
                single ? new(0)
                : scope.StartsWith("missing/", StringComparison.Ordinal) ? null
                : scope.StartsWith("b/", StringComparison.Ordinal) ? new(2)
                : new(1)
            );

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<TenantDatabase?>(
                fixture._openers.ContainsKey(index) ? new(index) : null
            );

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.CompletedTask;
            foreach (short index in fixture._openers.Keys.Order())
            {
                yield return new(index);
            }
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        )
        {
            if (single)
            {
                return ValueTask.FromResult<short?>(0);
            }
            return ValueTask.FromResult(
                _opened.TryGetValue(context, out object? index)
                    ? (short?)index
                    : Tagged(context)
            );
        }

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        )
        {
            DbContext context = fixture.Open(database.Index);
            _opened.Add(context, database.Index);
            Interlocked.Increment(ref _count);
            return ValueTask.FromResult(context);
        }

        // Contexts the tests open directly are matched by connection string.
        private short? Tagged(DbContext context)
        {
            string? connection = context.Database.GetConnectionString();
            foreach ((short index, Func<DbContext> open) in fixture._openers)
            {
                using DbContext probe = open();
                if (probe.Database.GetConnectionString() == connection)
                {
                    return index;
                }
            }
            return null;
        }
    }

    internal sealed class FakeCatalog : ITranslationCatalogSource
    {
        private readonly Dictionary<
            (string App, string? Tenant, string Locale),
            Dictionary<string, string>
        > _catalogs = [];

        public int Reads { get; private set; }

        public bool Failing { get; set; }

        public void SetDefaults()
        {
            Set(
                null,
                "en",
                new()
                {
                    ["assigned.title"] = "Ticket for {name}",
                    ["assigned.text"] = "{name} has a ticket.",
                    ["closed.title"] = "Closed",
                    ["closed.text"] = "A ticket was closed.",
                    ["security.title"] = "Security",
                    ["security.text"] = "Something changed.",
                }
            );
            Set(
                null,
                "it",
                new()
                {
                    ["assigned.title"] = "Ticket per {name}",
                    ["assigned.text"] = "{name} ha un ticket.",
                    ["closed.title"] = "Chiuso",
                    ["closed.text"] = "Un ticket chiuso.",
                    ["security.title"] = "Sicurezza",
                    ["security.text"] = "Qualcosa cambia.",
                }
            );
        }

        public void Set(
            string? tenant,
            string locale,
            Dictionary<string, string> messages
        ) => _catalogs[(App, tenant, locale)] = messages;

        public void Remove(string? tenant, string locale) =>
            _catalogs.Remove((App, tenant, locale));

        public Task<TranslationCatalogSnapshot?> ReadAsync(
            TranslationCatalogScope scope,
            string locale,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            if (Failing)
            {
                throw new InvalidOperationException("Catalog outage.");
            }
            return Task.FromResult(
                _catalogs.TryGetValue(
                    (scope.AppId, scope.TenantId, locale),
                    out Dictionary<string, string>? messages
                )
                    ? new TranslationCatalogSnapshot(
                        scope,
                        locale,
                        "r-" + locale + "-" + (scope.TenantId ?? "base"),
                        new Dictionary<string, string>(messages)
                    )
                    : null
            );
        }
    }

    internal sealed class FakeCatalogScope(Dictionary<string, string?> tenants)
        : IInboxCatalogScope
    {
        public ValueTask<string?> CatalogTenantAsync(
            string scope,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                tenants.TryGetValue(scope, out string? tenant) ? tenant : null
            );
    }

    internal sealed class FakeDirectory : IInboxRecipientDirectory
    {
        public Dictionary<AuthenticationSubject, string?> Locales { get; } = [];

        public ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<IReadOnlyList<InboxRecipient>>([
                .. subjects
                    .Where(Locales.ContainsKey)
                    .Select(subject => new InboxRecipient(
                        subject,
                        null,
                        Locales[subject],
                        "UTC"
                    )),
            ]);
    }

    internal sealed class FakeAccess : IInboxAccess
    {
        public Dictionary<string, InboxReader?> Readers { get; } = [];

        public HashSet<string> GroupLocales { get; } = [];

        public HashSet<string>? VisibleTypes { get; set; }

        public List<InboxScopeChoice> Scopes { get; } = [];

        // Thrown by ResolveReaderAsync when set.
        public Exception? ReaderFailure { get; set; }

        // ResolveReaderAsync waits for its token when set.
        public bool ReaderHangs { get; set; }

        public int ReaderCalls { get; private set; }

        public async ValueTask<InboxReader?> ResolveReaderAsync(
            ClaimsPrincipal principal,
            string scope,
            CancellationToken cancellationToken
        )
        {
            ReaderCalls++;
            if (ReaderFailure is not null)
            {
                throw ReaderFailure;
            }
            if (ReaderHangs)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            return Readers.TryGetValue(
                principal.Identity?.Name + "|" + scope,
                out InboxReader? reader
            )
                ? reader
                : null;
        }

        public ValueTask<InboxGroupPage> ExpandAsync(
            string scope,
            string group,
            string? cursor,
            int limit,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new InboxGroupPage([], null));

        public ValueTask<IReadOnlySet<AuthenticationSubject>> VisibleToAsync(
            string scope,
            InboxAudience audience,
            DateTimeOffset createdAt,
            IReadOnlyCollection<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<IReadOnlySet<AuthenticationSubject>>(
                subjects.ToHashSet()
            );

        public ValueTask<IReadOnlySet<int>> VisibleItemsAsync(
            AuthenticationSubject subject,
            string scope,
            IReadOnlyList<(
                InboxAudience Audience,
                DateTimeOffset CreatedAt
            )> items,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<IReadOnlySet<int>>(
                Enumerable.Range(0, items.Count).ToHashSet()
            );

        public ValueTask<IReadOnlySet<string>> GroupLocalesAsync(
            string scope,
            string group,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<IReadOnlySet<string>>(GroupLocales);

        public ValueTask<IReadOnlySet<string>> VisibleTypesAsync(
            AuthenticationSubject subject,
            string scope,
            IReadOnlyCollection<string> types,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<IReadOnlySet<string>>(
                types
                    .Where(type => VisibleTypes?.Contains(type) ?? true)
                    .ToHashSet()
            );

        public ValueTask<IReadOnlyList<InboxScopeChoice>> ScopesAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<IReadOnlyList<InboxScopeChoice>>(Scopes);

        public ClaimsPrincipal Reader(
            string name,
            string scope,
            AuthenticationSubject subject,
            string? locale = null,
            params InboxGroup[] groups
        )
        {
            Readers[name + "|" + scope] = new(subject, [.. groups], locale);
            return new(
                new ClaimsIdentity([new Claim(ClaimTypes.Name, name)], "test")
            );
        }
    }

    // Starts at a fixed instant and moves only when a test advances it.
    internal sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } =
            new(2026, 12, 3, 8, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;

        public void Advance(TimeSpan by) => Now += by;
    }

    internal sealed class FakeLimiter : IActionLimiter
    {
        public int Remaining { get; set; } = int.MaxValue;

        public List<ActionLimitKey> Keys { get; } = [];

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        )
        {
            Keys.AddRange(keys);
            if (Remaining <= 0)
            {
                return Task.FromResult(
                    Result.Failure(
                        new RetryAfterError(ActionLimits.ErrorCode, "Full.", 9)
                    )
                );
            }
            Remaining--;
            return Task.FromResult(Result.Success());
        }
    }
}
