using System.Collections.Concurrent;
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

    public bool Server { get; }

    public MailTenantRouter Router { get; }

    public MailTenantFixture(int databases, bool server = false)
    {
        Server = server;
        var options =
            new Dictionary<short, DbContextOptions<MailOutboxContext>>();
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
            options[index] = builder.Options;
        }
        Router = new MailTenantRouter(options);
    }

    public TenantDatabase Database(int index) => new((short)index);

    public async Task InitializeAsync()
    {
        foreach (TenantDatabase database in Router.Databases)
        {
            await using DbContext context = await Router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                default
            );
            await context.Database.EnsureCreatedAsync();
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
        await using DbContext context = await Router.OpenAsync(
            Database(index),
            TenantDatabaseAccess.Application,
            default
        );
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
        Router.Failing.Clear();
        if (Server)
        {
            foreach (TenantDatabase database in Router.Databases)
            {
                await using DbContext context = await Router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    default
                );
                await context.Database.EnsureDeletedAsync();
            }
        }
        foreach (string path in _paths.Where(File.Exists))
        {
            File.Delete(path);
        }
    }

    private sealed class AccountFactory(MailTenantRouter router)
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
}

// One database per index; IndexOfAsync answers from a tag set on the
// contexts it opens, which IndexReported can override.
internal sealed class MailTenantRouter(
    Dictionary<short, DbContextOptions<MailOutboxContext>> options
) : ITenantDatabaseRouter
{
    private readonly ConditionalWeakTable<DbContext, Tag> _tags = [];

    public IInterceptor[] Interceptors { get; set; } = [];

    public Func<short, short?>? IndexReported { get; set; }

    public ConcurrentDictionary<short, int> Opens { get; } = new();

    public HashSet<short> Unmapped { get; } = [];

    public HashSet<short> Failing { get; } = [];

    public IEnumerable<TenantDatabase> Databases =>
        options.Keys.Order().Select(index => new TenantDatabase(index));

    public TenantDatabase AccountDatabase { get; } = new(0);

    public ValueTask<TenantDatabase?> ForScopeAsync(
        string scope,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<TenantDatabase?>(AccountDatabase);

    public ValueTask<TenantDatabase?> ForIndexAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<TenantDatabase?>(
            options.ContainsKey(index) ? new TenantDatabase(index) : null
        );

    public async IAsyncEnumerable<TenantDatabase> AllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await Task.CompletedTask;
        foreach (TenantDatabase database in Databases)
        {
            yield return database;
        }
    }

    public ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult(
            _tags.TryGetValue(context, out Tag? tag)
                ? IndexReported is { } report
                    ? report(tag.Index)
                    : tag.Index
                : null
        );

    public ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        Opens.AddOrUpdate(database.Index, 1, (_, count) => count + 1);
        if (Failing.Contains(database.Index))
        {
            throw new InvalidOperationException("The database is down.");
        }
        // The caller owns and disposes the context.
#pragma warning disable CA2000
        if (Unmapped.Contains(database.Index))
        {
            return ValueTask.FromResult<DbContext>(
                new BareContext(
                    new DbContextOptionsBuilder<BareContext>()
                        .UseSqlite("Data Source=:memory:")
                        .Options
                )
            );
        }
        DbContextOptions<MailOutboxContext> chosen = options[database.Index];
        if (Interceptors.Length > 0)
        {
            chosen = new DbContextOptionsBuilder<MailOutboxContext>(chosen)
                .AddInterceptors(Interceptors)
                .Options;
        }
        var context = new MailOutboxContext(chosen);
        _tags.Add(context, new Tag(database.Index));
        return ValueTask.FromResult<DbContext>(context);
#pragma warning restore CA2000
    }

    private sealed class BareContext(DbContextOptions<BareContext> options)
        : DbContext(options);

    private sealed class Tag(short index)
    {
        public short Index { get; } = index;
    }
}
