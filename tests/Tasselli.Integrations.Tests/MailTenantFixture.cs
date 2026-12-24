using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing;
using Tasselli.Security.DataProtection;
using Tasselli.Templating.Scriban;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// Several tenant databases for the mail outbox: SQLite files, or databases on
// the PostgreSQL or SQL Server test server. Database 0 is the account
// database and holds the templates.
internal sealed class MailTenantFixture : IAsyncDisposable
{
    private readonly List<string> _paths = [];
    private readonly Dictionary<
        short,
        DbContextOptions<MailOutboxContext>
    > _options = [];
    private readonly ConditionalWeakTable<DbContext, Tag> _tags = [];

    private readonly bool _cataloged;
    private CatalogTenants<MailOutboxContext>? _catalog;

    public bool Server { get; }

    // Answers the index of a context from a tag set on the contexts it opens,
    // which IndexReported can override.
    public FakeTenantRouter Router { get; private set; }

    public IInterceptor[] Interceptors { get; set; } = [];

    public Func<short, short?>? IndexReported { get; set; }

    public HashSet<short> Unmapped { get; } = [];

    public IEnumerable<TenantDatabase> Databases =>
        _options.Keys.Order().Select(index => new TenantDatabase(index));

    // With catalog, the databases of the tenants sit behind the catalog router.
    public MailTenantFixture(
        int databases,
        bool server = false,
        bool catalog = false
    )
    {
        Server = server;
        _cataloged = catalog;
        for (short index = 0; index < databases; index++)
        {
            var builder = new DbContextOptionsBuilder<MailOutboxContext>();
            if (server)
            {
                TestServer.Use(builder, "mailt");
            }
            else
            {
                string path = System.IO.Path.Combine(
                    System.IO.Path.GetTempPath(),
                    "tasselli-tenant-mail-"
                        + Guid.NewGuid().ToString("N")
                        + ".db"
                );
                _paths.Add(path);
                builder.UseSqlite(
                    "Data Source=" + path + ";Pooling=False;Default Timeout=30"
                );
            }
            _options[index] = builder.Options;
        }
        Router = new FakeTenantRouter([.. _options.Keys.Order()])
        {
            Scope = _ => 0,
            IndexOf = context =>
                new(
                    !_tags.TryGetValue(context, out Tag? tag) ? null
                    : IndexReported is { } report ? report(tag.Index)
                    : tag.Index
                ),
            Open = (database, _, _) =>
                ValueTask.FromResult(Open(database.Index)),
        };
    }

    public TenantDatabase Database(int index) => new((short)index);

    public async Task InitializeAsync()
    {
        foreach (TenantDatabase database in Databases)
        {
            await using DbContext context = await Router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                default
            );
            await context.Database.EnsureCreatedAsync();
        }
        if (_cataloged)
        {
            await UseCatalogAsync();
        }
        var store = new EfMailTemplateStore<MailOutboxContext>(
            new AccountFactory(Router)
        );
        await store.SaveAsync(
            "qa",
            "welcome",
            "en",
            new MailTemplateContent(
                "Welcome {{ Name }}",
                "Hello {{ Name }}",
                "<p>Hello {{ html.escape Name }}</p>"
            )
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            },
            null,
            DateTimeOffset.UtcNow,
            default
        );
    }

    public async Task SuspendAsync(short index)
    {
        if (_catalog is { } catalog)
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
        if (_catalog is { } catalog)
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
        if (_catalog is { } catalog)
        {
            await catalog.BreakAsync(index);
        }
        else
        {
            Router.Unavailable.Add(index);
        }
    }

    public ServiceProvider Services(
        RecordingTransport transport,
        Action<MailOutboxOptions>? configure = null,
        Action<IServiceCollection>? extra = null,
        Action<MailOutboxTenantDispatcherOptions>? tenant = null,
        bool tenantDispatcher = true
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<ITenantDatabaseRouter>(Router);
        services.AddSingleton<IDbContextFactory<MailOutboxContext>>(
            new AccountFactory(Router)
        );
        services.AddTasselliMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.DefaultLocale = "en";
        });
        services.AddTasselliMailTemplateStore<MailOutboxContext>();
        services.AddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.AddSingleton<IBinarySecretProtector>(
            new DataProtectionSecretProtector(MailOutboxFixture.Keys)
        );
        services.AddSingleton<IMailTransport>(transport);
        services.AddTasselliMailOutbox<MailOutboxContext>(options =>
        {
            options.MessageIdDomain = "mail.test";
            options.DefaultFrom = "noreply@app.test";
            configure?.Invoke(options);
        });
        if (tenantDispatcher)
        {
            services.AddTasselliTenantMailOutboxDispatcher<MailOutboxContext>(
                tenant
            );
        }
        extra?.Invoke(services);
        return services.BuildServiceProvider(validateScopes: true);
    }

    public async Task<MailOutboxRecord[]> RowsAsync(int index)
    {
        // Not through the router, which refuses a broken tenant.
        await using DbContext context = Open((short)index);
        return await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .OrderBy(row => row.CreatedUtcTicks)
            .ToArrayAsync();
    }

    public static MailOutboxItem Item(
        string recipient = "ada@example.test",
        string? sender = null
    ) => MailOutboxFixture.Item(recipient) with { Sender = sender };

    public async ValueTask DisposeAsync()
    {
        Router.Broken.Clear();
        if (Server)
        {
            foreach (TenantDatabase database in Databases)
            {
                await using DbContext context = await Router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    default
                );
                await context.Database.EnsureDeletedAsync();
            }
        }
        if (_catalog is { } catalog)
        {
            await catalog.DisposeAsync();
        }
        foreach (string path in _paths.Where(File.Exists))
        {
            File.Delete(path);
        }
    }

    private async Task UseCatalogAsync()
    {
        _catalog = await CatalogTenants<MailOutboxContext>.CreateAsync(
            Server,
            _options
                .Where(pair => pair.Key != 0)
                .ToDictionary(
                    pair => pair.Key,
                    pair => (Func<MailOutboxContext>)(() => new(pair.Value))
                )
        );
        ITenantDatabaseRouter router = _catalog.Router;
        Router = new FakeTenantRouter(router)
        {
            Scope = _ => 0,
            Running = () => _catalog.Running,
            IndexOf = context =>
                _tags.TryGetValue(context, out Tag? tag)
                    ? new(tag.Index)
                    : router.IndexOfAsync(context, default),
            Open = (database, access, cancellationToken) =>
                database.Index == 0
                    ? ValueTask.FromResult(Open(0))
                    : router.OpenAsync(database, access, cancellationToken),
        };
    }

    private DbContext Open(short index)
    {
        if (Unmapped.Contains(index))
        {
            return new BareContext(
                new DbContextOptionsBuilder<BareContext>()
                    .UseSqlite("Data Source=:memory:")
                    .Options
            );
        }
        DbContextOptions<MailOutboxContext> chosen = _options[index];
        if (Interceptors.Length > 0)
        {
            chosen = new DbContextOptionsBuilder<MailOutboxContext>(chosen)
                .AddInterceptors(Interceptors)
                .Options;
        }
        var context = new MailOutboxContext(chosen);
        _tags.Add(context, new Tag(index));
        return context;
    }

    private sealed class AccountFactory(FakeTenantRouter router)
        : IDbContextFactory<MailOutboxContext>
    {
        public MailOutboxContext CreateDbContext() =>
            (MailOutboxContext)
                router
                    .OpenAsync(
                        router.AccountDatabase,
                        TenantDatabaseAccess.Application,
                        default
                    )
                    .AsTask()
                    .GetAwaiter()
                    .GetResult();
    }

    private sealed class BareContext(DbContextOptions<BareContext> options)
        : DbContext(options);

    private sealed class Tag(short index)
    {
        public short Index { get; } = index;
    }
}
