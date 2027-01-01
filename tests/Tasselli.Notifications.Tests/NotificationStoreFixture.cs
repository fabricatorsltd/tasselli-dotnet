using System.Collections.Concurrent;
using System.Data.Common;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Localization;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Security.DataProtection;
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
    public const string DigestType = "helpdesk.ticket.summarized";
    public const string App = "helpdesk";
    public const string SecurityType = "tasselli.security.test";
    public const string UnsubscribeOrigin = "https://app.example.com";

    // The test key of the unsubscribe tokens, id 1.
    public static readonly NotificationUnsubscribeKey UnsubscribeKey = new(
        1,
        [.. Enumerable.Range(0, 32).Select(value => (byte)value)]
    );

    private readonly bool _server;
    private readonly string _prefix;
    private readonly List<string> _files = [];
    private readonly Dictionary<short, Func<DbContext>> _openers = [];

    private IHost? _host;
    private IServiceScope? _scope;

    public FakeCatalog Catalog { get; } = new();

    // Set when the databases of the tenants sit behind the catalog router.
    public CatalogTenants<TenantStoreContext>? Tenancy { get; private set; }

    public FakeAccess Access { get; } = new();

    public FakeDirectory Directory { get; } = new();

    public FakeLimiter Limiter { get; } = new();

    public FakeOutbox Outbox { get; } = new();

    public FakeChannel Channel { get; } = new();

    public ManualClock Clock { get; } = new();

    // Sees every command of every context the fixture opens.
    public CommandLog Commands { get; } = new();

    public int Opened => Router.Openings.Count;

    public Dictionary<string, string?> CatalogTenants { get; } = [];

    public IServiceProvider Services { get; private set; } = null!;

    public FakeTenantRouter Router { get; private set; } = null!;

    public bool Tenants { get; private set; }

    // The EF mail outbox on database 0 instead of FakeOutbox.
    public bool RealOutbox { get; private set; }

    public INotificationInbox Inbox =>
        Services.GetRequiredService<INotificationInbox>();

    public INotificationWriter Writer =>
        Services.GetRequiredService<INotificationWriter>();

    private NotificationStoreFixture(bool server, string prefix)
    {
        _server = server;
        _prefix = prefix;
    }

    public static async Task<NotificationStoreFixture> CreateAsync(
        bool server = false,
        bool tenants = false,
        Action<NotificationOptions>? configure = null,
        bool limiter = false,
        Action<NotificationDispatcherOptions>? dispatch = null,
        bool realOutbox = false,
        Action<IServiceCollection>? extra = null,
        string prefix = "notify",
        bool catalog = false,
        Func<
            DbContextOptions<TenantStoreContext>,
            TenantStoreContext
        >? context = null
    )
    {
        context ??= options => new TenantStoreContext(options);
        var fixture = new NotificationStoreFixture(server, prefix)
        {
            Tenants = tenants,
        };
        fixture.Catalog.SetDefaults();
        if (tenants)
        {
            fixture._openers[0] = fixture.Database<AccountStoreContext>(
                options => new AccountStoreContext(options)
            );
            fixture._openers[1] = fixture.Database(context);
            fixture._openers[2] = fixture.Database(context);
        }
        else
        {
            fixture._openers[0] = fixture.Database(context);
        }
        foreach (Func<DbContext> open in fixture._openers.Values)
        {
            await using DbContext created = open();
            await created.Database.EnsureCreatedAsync();
        }
        fixture.Router = fixture.CreateRouter();
        if (catalog)
        {
            await fixture.UseCatalogAsync();
        }
        fixture.RealOutbox = realOutbox;
        fixture._host = fixture.Build(configure, limiter, dispatch, extra);
        fixture._scope = fixture._host.Services.CreateScope();
        fixture.Services = fixture._scope.ServiceProvider;
        return fixture;
    }

    public async Task SuspendAsync(short index)
    {
        if (Tenancy is { } tenancy)
        {
            await tenancy.SuspendAsync(index);
        }
        else
        {
            Router.Suspended.Add(index);
        }
    }

    public async Task ResumeAsync(short index)
    {
        if (Tenancy is { } tenancy)
        {
            await tenancy.ResumeAsync(index);
        }
        else
        {
            Router.Suspended.Clear();
        }
    }

    // The tenant of one database cannot be used.
    public async Task BreakAsync(short index)
    {
        if (Tenancy is { } tenancy)
        {
            await tenancy.BreakAsync(index);
        }
        else
        {
            Router.Unavailable.Add(index);
        }
    }

    public IHost Build(
        Action<NotificationOptions>? configure = null,
        bool limiter = false,
        Action<NotificationDispatcherOptions>? dispatch = null,
        Action<IServiceCollection>? extra = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        AddServices(builder.Services, configure, limiter, dispatch, true);
        extra?.Invoke(builder.Services);
        return builder.Build();
    }

    // The fixture's store, ports and types, for hosts the tests build.
    public void AddServices(
        IServiceCollection services,
        Action<NotificationOptions>? configure = null,
        bool limiter = false,
        Action<NotificationDispatcherOptions>? dispatch = null,
        bool dispatcher = false
    )
    {
        services.AddLogging();
        services.AddSingleton<ITenantDatabaseRouter>(Router);
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<ITranslationCatalogSource>(Catalog);
        services.AddSingleton<IInboxAccess>(Access);
        services.AddSingleton<IInboxRecipientDirectory>(Directory);
        if (RealOutbox)
        {
            services.AddSingleton<IDbContextFactory<TenantStoreContext>>(
                new Factory(() => (TenantStoreContext)Open(0))
            );
            services.AddSingleton<IBinarySecretProtector>(
                new DataProtectionSecretProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
            services.AddTasselliMailOutbox<TenantStoreContext>(options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
            });
        }
        else
        {
            services.AddSingleton<IMailOutbox>(Outbox);
        }
        services.AddSingleton<IInboxRealtimeChannel>(Channel);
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
                .Add(DigestType, type =>
                    type.Catalog(App, "closed.title", "closed.text")
                        .Defaults(InboxSetting.On, InboxSetting.Daily)
                        .Allow(InboxChannel.InApp, InboxChannel.Mail)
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
            options.UnsubscribeKeys = [UnsubscribeKey];
            configure?.Invoke(options);
        });
        // Only hosts the dispatcher tests build run it, so a started web
        // host never claims deliveries behind a test's back.
        if (dispatcher)
        {
            services.AddTasselliNotificationDispatcher<TenantStoreContext>(
                options =>
                {
                    options.PublicUnsubscribeOrigin = UnsubscribeOrigin;
                    dispatch?.Invoke(options);
                }
            );
        }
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
        if (Tenancy is { } tenancy)
        {
            await tenancy.DisposeAsync();
        }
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

    // Knows each context it opened by reference, as a product router would
    // know the tenant tag it set.
    private FakeTenantRouter CreateRouter()
    {
        var opened = new ConditionalWeakTable<DbContext, object>();
        return new([.. _openers.Keys.Order()])
        {
            Scope = scope =>
                !Tenants ? 0
                : scope.StartsWith("missing/", StringComparison.Ordinal) ? null
                : scope.StartsWith("b/", StringComparison.Ordinal) ? (short)2
                : (short)1,
            IndexOf = context =>
                new(
                    !Tenants ? 0
                    : opened.TryGetValue(context, out object? index)
                        ? (short?)index
                    : Tagged(context)
                ),
            Open = (database, _, _) =>
            {
                DbContext context = Open(database.Index);
                opened.Add(context, database.Index);
                return ValueTask.FromResult(context);
            },
        };
    }

    // Database 0 stays the one of the fixture, in the place of the account
    // database; databases 1 and 2 are those of the tenants of their scopes.
    private async Task UseCatalogAsync()
    {
        Tenancy = await CatalogTenants<TenantStoreContext>.CreateAsync(
            _server,
            _openers
                .Where(pair => pair.Key != 0)
                .ToDictionary(
                    pair => pair.Key,
                    pair =>
                        (Func<TenantStoreContext>)(
                            () => (TenantStoreContext)pair.Value()
                        )
                ),
            scope =>
                scope.StartsWith("missing/", StringComparison.Ordinal) ? null
                : scope.StartsWith("b/", StringComparison.Ordinal) ? "t2"
                : "t1"
        );
        ITenantDatabaseRouter router = Tenancy.Router;
        Func<DbContext, ValueTask<short?>> tagged = Router.IndexOf!;
        Router = new FakeTenantRouter(router)
        {
            Scope = scope =>
                router
                    .ForScopeAsync(scope, default)
                    .AsTask()
                    .GetAwaiter()
                    .GetResult()
                    ?.Index,
            Running = () => Tenancy.Running,
            // A context the catalog opened, or one of the fixture.
            IndexOf = async context =>
                await router.IndexOfAsync(context, default)
                ?? await tagged(context),
            Open = (database, access, cancellationToken) =>
                database.Index == 0
                    ? ValueTask.FromResult(Open(0))
                    : router.OpenAsync(database, access, cancellationToken),
        };
    }

    // Contexts the tests open directly are matched by connection string.
    private short? Tagged(DbContext context)
    {
        string? connection = context.Database.GetConnectionString();
        foreach ((short index, Func<DbContext> open) in _openers)
        {
            using DbContext probe = open();
            if (probe.Database.GetConnectionString() == connection)
            {
                return index;
            }
        }
        return null;
    }

    private Func<DbContext> Database<T>(Func<DbContextOptions<T>, T> create)
        where T : DbContext
    {
        DbContextOptions<T> options;
        if (_server)
        {
            options = new DbContextOptionsBuilder<T>(
                TestServer.Options<T>(
                    TestServer.ConnectionString(TestServer.NewDatabase(_prefix))
                )
            )
                .AddInterceptors(Commands)
                .Options;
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
                .AddInterceptors(Commands)
                .Options;
        }
        return () => create(options);
    }

    internal class TenantStoreContext(
        DbContextOptions<TenantStoreContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliNotifications();
            // For the databases of the tenants behind the catalog router.
            modelBuilder.ApplyTasselliTenantIdentity();
            modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
            modelBuilder.ApplyConfiguration(
                new MailOutboxMarkerConfiguration()
            );
        }
    }

    internal sealed class Factory(Func<TenantStoreContext> open)
        : IDbContextFactory<TenantStoreContext>
    {
        public TenantStoreContext CreateDbContext() => open();
    }

    internal sealed class AccountStoreContext(
        DbContextOptions<AccountStoreContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotifications();
    }

    internal sealed class FakeCatalog : ITranslationCatalogSource
    {
        private readonly Dictionary<
            (string App, string? Tenant, string Locale),
            Dictionary<string, string>
        > _catalogs = [];

        public int Reads { get; private set; }

        public bool Failing { get; set; }

        // Reads never complete and ignore their token when set.
        public bool Hanging { get; set; }

        // Reads of this app wait Delay first, ignoring their token.
        public string? DelayedApp { get; set; }

        public TimeSpan Delay { get; set; }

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
            Dictionary<string, string> messages,
            string app = App
        ) => _catalogs[(app, tenant, locale)] = messages;

        public void Remove(string? tenant, string locale) =>
            _catalogs.Remove((App, tenant, locale));

        public async Task<TranslationCatalogSnapshot?> ReadAsync(
            TranslationCatalogScope scope,
            string locale,
            CancellationToken cancellationToken
        )
        {
            if (scope.AppId == DelayedApp)
            {
                await Task.Delay(Delay, CancellationToken.None);
            }
            return await ReadNowAsync(scope, locale);
        }

        private Task<TranslationCatalogSnapshot?> ReadNowAsync(
            TranslationCatalogScope scope,
            string locale
        )
        {
            Reads++;
            if (Hanging)
            {
                return new TaskCompletionSource<TranslationCatalogSnapshot?>().Task;
            }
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
        private int _calls;

        public ConcurrentDictionary<
            AuthenticationSubject,
            string?
        > Locales { get; } = [];

        public ConcurrentDictionary<
            AuthenticationSubject,
            string
        > Addresses { get; } = [];

        public ConcurrentDictionary<
            AuthenticationSubject,
            string
        > Zones { get; } = [];

        // Awaited in ResolveAsync when set.
        public Func<Task>? OnResolve { get; set; }

        public int Calls => _calls;

        public async ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            if (OnResolve is { } hook)
            {
                await hook();
            }
            return
            [
                .. subjects
                    .Where(subject =>
                        Locales.ContainsKey(subject)
                        || Addresses.ContainsKey(subject)
                    )
                    .Select(subject => new InboxRecipient(
                        subject,
                        Addresses.GetValueOrDefault(subject),
                        Locales.GetValueOrDefault(subject),
                        Zones.GetValueOrDefault(subject, "UTC")
                    )),
            ];
        }
    }

    // Records every enqueue; a deduplication key seen before answers
    // Duplicate, as the outbox marker does.
    internal sealed class FakeOutbox : IMailOutbox
    {
        public ConcurrentQueue<MailOutboxItem> Items { get; } = [];

        public ConcurrentDictionary<string, int> Keys { get; } = [];

        public Func<MailOutboxItem, Task>? OnEnqueue { get; set; }

        // What CancelAsync answers; without it the outbox cannot cancel.
        public Func<Guid, Task<bool>>? Cancel { get; set; }

        public async Task<MailEnqueueResult> EnqueueAndSaveAsync(
            MailOutboxItem item,
            CancellationToken cancellationToken = default
        )
        {
            Items.Enqueue(item);
            if (OnEnqueue is { } hook)
            {
                await hook(item);
            }
            int seen = Keys.AddOrUpdate(
                item.DeduplicationKey ?? "",
                1,
                (_, count) => count + 1
            );
            return new(seen == 1 ? Guid.NewGuid() : Guid.Empty, "m", seen > 1);
        }

        public Task<bool> CancelAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => Cancel?.Invoke(id) ?? throw new NotSupportedException();

        public Task<MailRequeueResult> RequeueUnknownAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> AbandonUnknownAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<OffsetPage<MailOutboxEntry>> QueryAsync(
            MailOutboxFilter filter,
            OffsetPaginationRequest page,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<MailKeyRingProbe> ProbeKeyRingAsync(
            int sampleSize,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    internal sealed class FakeChannel : IInboxRealtimeChannel
    {
        public ConcurrentQueue<InboxNotice> Notices { get; } = [];

        public bool Failing { get; set; }

        // Never completes and ignores its token.
        public bool Hanging { get; set; }

        public Action<InboxNotice>? OnSend { get; set; }

        public Task SendAsync(
            InboxNotice notice,
            CancellationToken cancellationToken
        )
        {
            Notices.Enqueue(notice);
            OnSend?.Invoke(notice);
            if (Hanging)
            {
                return new TaskCompletionSource().Task;
            }
            return Failing
                ? throw new InvalidOperationException("Hub down.")
                : Task.CompletedTask;
        }
    }

    internal class FakeAccess : IInboxAccess
    {
        private int _expanded;

        public Dictionary<string, InboxReader?> Readers { get; } = [];

        public HashSet<string> GroupLocales { get; } = [];

        public HashSet<string>? VisibleTypes { get; set; }

        public List<InboxScopeChoice> Scopes { get; } = [];

        // Thrown by ResolveReaderAsync when set.
        public Exception? ReaderFailure { get; set; }

        // ResolveReaderAsync waits for its token when set.
        public bool ReaderHangs { get; set; }

        public int ReaderCalls { get; private set; }

        public ConcurrentDictionary<
            string,
            AuthenticationSubject[]
        > Members { get; } = [];

        public ConcurrentDictionary<
            AuthenticationSubject,
            bool
        > Hidden { get; } = [];

        public int PageSize { get; set; } = 200;

        // The subjects of each VisibleToAsync call.
        public ConcurrentQueue<AuthenticationSubject[]> VisibleCalls { get; } =
        [];

        // Awaited in VisibleToAsync when set.
        public Func<CancellationToken, Task>? OnVisible { get; set; }

        // VisibleItemsAsync answers no item when set.
        public bool HiddenItems { get; set; }

        // Every page answers the first members again with a next cursor.
        public bool Cycling { get; set; }

        // Awaited before each page with the page's number, from 1, outside
        // any transaction of the dispatcher.
        public Func<int, Task>? BeforeExpand { get; set; }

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

        public async ValueTask<InboxGroupPage> ExpandAsync(
            string scope,
            string group,
            string? cursor,
            int limit,
            CancellationToken cancellationToken
        )
        {
            if (BeforeExpand is { } hook)
            {
                await hook(Interlocked.Increment(ref _expanded));
            }
            AuthenticationSubject[] members = Members.GetValueOrDefault(
                group,
                []
            );
            int start = cursor is null
                ? 0
                : int.Parse(cursor, CultureInfo.InvariantCulture);
            int end = Math.Min(
                members.Length,
                start + Math.Min(limit, PageSize)
            );
            return new InboxGroupPage(
                [.. members[start..end]],
                Cycling ? "0"
                    : end < members.Length
                        ? end.ToString(CultureInfo.InvariantCulture)
                    : null
            );
        }

        public async ValueTask<
            IReadOnlySet<AuthenticationSubject>
        > VisibleToAsync(
            string scope,
            InboxAudience audience,
            DateTimeOffset createdAt,
            IReadOnlyCollection<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        )
        {
            VisibleCalls.Enqueue([.. subjects]);
            if (OnVisible is { } hook)
            {
                await hook(cancellationToken);
            }
            return subjects
                .Where(subject => !Hidden.ContainsKey(subject))
                .ToHashSet();
        }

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
                HiddenItems ? [] : Enumerable.Range(0, items.Count).ToHashSet()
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

    // Records the text and parameter values of commands while Recording,
    // failed ones in Failed, and every error message in Errors; AfterReader
    // runs once a query has executed. Savepoints counts the ones created, and
    // Flags keeps, while Recording, whether each command ran in a transaction
    // and with AutoSavepointsEnabled.
    internal sealed class CommandLog
        : DbCommandInterceptor,
            IDbTransactionInterceptor
    {
        private int _savepoints;

        public int Savepoints => Volatile.Read(ref _savepoints);

        public ConcurrentQueue<(
            bool InTransaction,
            bool Automatic
        )> Flags { get; } = [];

        public bool Recording { get; set; }

        public ConcurrentQueue<(
            string Text,
            object?[] Values
        )> Executed { get; } = [];

        public ConcurrentQueue<string> Failed { get; } = [];

        // The message of every failed command, recorded or not.
        public ConcurrentQueue<string> Errors { get; } = [];

        public Func<DbCommand, Task>? AfterReader { get; set; }

        // The same for a statement that answers no rows.
        public Func<DbCommand, Task>? AfterNonQuery { get; set; }

        public ValueTask<InterceptionResult> CreatingSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _savepoints);
            return ValueTask.FromResult(result);
        }

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            DbDataReader result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command, eventData);
            if (AfterReader is { } hook)
            {
                await hook(command);
            }
            return result;
        }

        public override async ValueTask<int> NonQueryExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            int result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command, eventData);
            if (AfterNonQuery is { } hook)
            {
                await hook(command);
            }
            return result;
        }

        public override Task CommandFailedAsync(
            DbCommand command,
            CommandErrorEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            Errors.Enqueue(eventData.Exception.Message);
            if (Recording)
            {
                Failed.Enqueue(command.CommandText);
            }
            return Task.CompletedTask;
        }

        private void Record(DbCommand command, CommandEventData eventData)
        {
            if (Recording)
            {
                Flags.Enqueue(
                    (
                        command.Transaction is not null,
                        eventData.Context!.Database.AutoSavepointsEnabled
                    )
                );
                Executed.Enqueue(
                    (
                        command.CommandText,
                        [
                            .. command
                                .Parameters.Cast<DbParameter>()
                                .Select(parameter => parameter.Value),
                        ]
                    )
                );
            }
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
