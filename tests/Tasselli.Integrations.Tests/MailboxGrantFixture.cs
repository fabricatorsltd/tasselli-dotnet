using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The mailbox of a host, saved with its consent.
internal sealed class HostMailbox
{
    public string Id { get; set; } = "";
    public long Revision { get; set; }
}

internal sealed class HostNote
{
    public Guid Id { get; set; }
    public string Text { get; set; } = "";
}

internal sealed class MailboxGrantContext(
    DbContextOptions<MailboxGrantContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<HostMailbox>().ToTable("host_mailboxes");
        modelBuilder.Entity<HostNote>().ToTable("host_notes");
        modelBuilder.ApplyTasselliMailboxGrants();
    }
}

// The databases of a host that connects mailboxes: one, or one for each tenant
// behind a router. SQLite, or the PostgreSQL or SQL Server test server.
internal sealed class MailboxGrantFixture
    : IDbContextFactory<MailboxGrantContext>,
        IAsyncDisposable
{
    public const string Google = "google-mail";
    public const string Microsoft = "microsoft-mail";
    public const string Client = "mail-client";
    public const string Directory =
        "https://login.microsoftonline.com/0f0f0f0f-0000-4000-8000-000000000001/v2.0";

    private readonly List<string> _paths = [];
    private readonly bool _server;
    private readonly DbContextOptions<MailboxGrantContext>[] _options;
    private readonly ConditionalWeakTable<DbContext, Tag> _tags = [];

    public static AuthenticationSubject Ada { get; } =
        new("host", new("11111111-0000-4000-8000-000000000001"));
    public static AuthenticationSubject Bob { get; } =
        new("host", new("11111111-0000-4000-8000-000000000002"));

    public FakeTenantRouter? Router { get; }

    // The databases whose context does not map the tables.
    public HashSet<short> Unmapped { get; } = [];
    public TestClock Clock { get; } = new();
    public PlayedRevocation Revocation { get; } = new();
    public PlayedRenewal Renewal { get; } = new();
    public PlayedAuthority Authority { get; } = new();
    public PlayedObserver Observer { get; } = new();
    public PlayedProtector Protector { get; } = new();

    // The warnings of every node.
    public PlayedLog Log { get; } = new();

    // Without databases of tenants there is no router and every index is null.
    public MailboxGrantFixture(
        bool server,
        short tenants = 0,
        bool retry = false,
        int timeout = 30,
        params IInterceptor[] interceptors
    )
    {
        _server = server;
        _options =
        [
            .. Enumerable
                .Range(0, Math.Max(1, (int)tenants))
                .Select(_ => Options(server, retry, timeout, interceptors)),
        ];
        if (tenants > 0)
        {
            Router = new FakeTenantRouter([
                .. Enumerable.Range(0, tenants).Select(index => (short)index),
            ])
            {
                IndexOf = context =>
                    new(
                        _tags.TryGetValue(context, out Tag? tag)
                            ? tag.Index
                            : null
                    ),
                Open = (database, _, _) => new(Open(database.Index)),
            };
        }
    }

    public static async Task<MailboxGrantFixture> CreateAsync(
        bool server,
        short tenants = 0,
        bool retry = false,
        int timeout = 30,
        params IInterceptor[] interceptors
    )
    {
        var fixture = new MailboxGrantFixture(
            server,
            tenants,
            retry,
            timeout,
            interceptors
        );
        foreach (
            DbContextOptions<MailboxGrantContext> options in fixture._options
        )
        {
            await using var context = new MailboxGrantContext(options);
            await context.Database.EnsureCreatedAsync();
        }
        return fixture;
    }

    public MailboxGrantContext CreateDbContext() => new(_options[0]);

    public DbContext Open(short? index = null)
    {
        if (index is { } bare && Unmapped.Contains(bare))
        {
            return new BareContext(
                new DbContextOptionsBuilder<BareContext>()
                    .UseSqlite("Data Source=:memory:")
                    .Options
            );
        }
        var context = new MailboxGrantContext(_options[index ?? 0]);
        _tags.Add(context, new Tag(index ?? 0));
        return context;
    }

    // One process of the host.
    public Node Start(
        Action<MailboxGrantStoreOptions>? configure = null,
        TimeProvider? clock = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging(logging => logging.AddProvider(Log));
        services.AddSingleton(clock ?? Clock);
        services.AddSingleton<ISecretProtector>(Protector);
        services.AddSingleton<IMailboxGrantObserver>(Observer);
        services.AddScoped<IProviderTokenRevocation>(_ => Revocation);
        services.AddScoped<IMailboxGrantRenewal>(_ => Renewal);
        services.AddScoped<IMailConnectionAuthority>(_ => Authority);
        if (Router is { } router)
        {
            services.AddSingleton<ITenantDatabaseRouter>(router);
        }
        else
        {
            services.AddSingleton<IDbContextFactory<MailboxGrantContext>>(this);
        }
        services.AddTasselliMailboxGrants<MailboxGrantContext>(configure);
        return new(this, services.BuildServiceProvider(validateScopes: true));
    }

    public static ProviderAccountKey Account(
        string subject,
        string provider = Google
    ) =>
        new(
            provider,
            provider == Microsoft ? Directory : "https://accounts.google.com",
            subject
        );

    // What the flow gives to the completion.
    public MailboxConsent Consent(
        string id,
        string account = "account-1",
        string provider = Google,
        AuthenticationSubject? person = null,
        DateTimeOffset? started = null,
        short? index = null,
        string token = "refresh",
        bool large = true,
        long version = 0,
        MailCapability capabilities = MailCapability.Send,
        string? sharedMailbox = null
    )
    {
        ProviderAccountKey key = Account(account, provider);
        string payload = MailboxGrantSeal.Protect(
            Protector,
            MailboxGrantSeal.Grant(id, index),
            new MailboxGrantSecret(
                key,
                Client,
                ["openid", "mail"],
                token,
                sharedMailbox
            )
        );
        return new(
            id,
            index,
            1,
            person ?? Ada,
            key,
            provider == Microsoft
                ? MailProvider.MicrosoftGraph
                : MailProvider.Gmail,
            "mailbox",
            "ada@example.test",
            capabilities,
            started ?? Clock.Now,
            new(
                id,
                index,
                Math.Max(version, Clock.Now.UtcTicks),
                provider,
                InboxRealtimeGroups.SubjectKey(person ?? Ada),
                capabilities,
                large,
                Clock.Now,
                null,
                payload
            )
        );
    }

    public async Task<MailboxGrantRecord?> GrantAsync(
        string id,
        short? index = null
    )
    {
        string key = MailboxGrantKey.OfConnection(id);
        await using DbContext context = Open(index);
        return await context
            .Set<MailboxGrantRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(row => row.KeyHash == key);
    }

    public async Task<MailboxRevocationRecord[]> RevocationsAsync(
        short? index = null
    )
    {
        await using DbContext context = Open(index);
        return await context
            .Set<MailboxRevocationRecord>()
            .AsNoTracking()
            .OrderBy(row => row.ConnectionId)
            .ToArrayAsync();
    }

    public async Task<string[]> NotesAsync(short? index = null)
    {
        await using DbContext context = Open(index);
        return await context
            .Set<HostNote>()
            .Select(note => note.Text)
            .Order()
            .ToArrayAsync();
    }

    // Changes a row as an operator or a damage would.
    public async Task EditAsync<T>(
        Action<T> edit,
        System.Linq.Expressions.Expression<Func<T, bool>> which,
        short? index = null
    )
        where T : class
    {
        await using DbContext context = Open(index);
        edit(await context.Set<T>().SingleAsync(which));
        await context.SaveChangesAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_server)
        {
            foreach (DbContextOptions<MailboxGrantContext> options in _options)
            {
                await using var context = new MailboxGrantContext(options);
                await context.Database.EnsureDeletedAsync();
            }
        }
        foreach (string path in _paths.Where(File.Exists))
        {
            File.Delete(path);
        }
    }

    private DbContextOptions<MailboxGrantContext> Options(
        bool server,
        bool retry,
        int timeout,
        IInterceptor[] interceptors
    )
    {
        var builder = new DbContextOptionsBuilder<MailboxGrantContext>();
        if (server)
        {
            TestServer.Use(builder, "mailboxes");
        }
        else
        {
            string path = Path.Combine(
                Path.GetTempPath(),
                "tasselli-mailboxes-" + Guid.NewGuid().ToString("N") + ".db"
            );
            _paths.Add(path);
            builder.UseSqlite(
                $"Data Source={path};Pooling=False;Default Timeout={timeout}",
                sqlite =>
                {
                    if (retry)
                    {
                        sqlite.ExecutionStrategy(
                            dependencies => new RetryingStrategy(dependencies)
                        );
                    }
                }
            );
        }
        return builder.AddInterceptors(interceptors).Options;
    }

    internal sealed class Node(
        MailboxGrantFixture fixture,
        ServiceProvider services
    ) : IAsyncDisposable
    {
        public IServiceProvider Services => services;
        public IMailboxGrantStore Store =>
            services.GetRequiredService<IMailboxGrantStore>();
        public IMailboxGrantWriter Writer =>
            services.GetRequiredService<IMailboxGrantWriter>();
        public MailboxGrantPass Pass =>
            services.GetRequiredService<MailboxGrantPass>();
        public MailboxGrantWorker Worker =>
            services
                .GetServices<IHostedService>()
                .OfType<MailboxGrantWorker>()
                .Single();
        public ISubjectErasureParticipant Erasure =>
            services.GetRequiredService<ISubjectErasureParticipant>();

        // The completion of the host: its own row and the consent.
        public async Task ConnectAsync(
            MailboxConsent consent,
            Func<Task>? beforeSave = null
        )
        {
            await using DbContext context = fixture.Open(consent.DatabaseIndex);
            await StageAsync(consent, context);
            if (beforeSave is not null)
            {
                await beforeSave();
            }
            await context.SaveChangesAsync();
        }

        public async Task StageAsync(MailboxConsent consent, DbContext context)
        {
            HostMailbox? mailbox = await context
                .Set<HostMailbox>()
                .FindAsync(consent.ConnectionId);
            if (mailbox is null)
            {
                context.Add(
                    new HostMailbox { Id = consent.ConnectionId, Revision = 1 }
                );
            }
            else
            {
                mailbox.Revision++;
            }
            await Writer.SaveAsync(consent, context);
        }

        public async Task<bool> DisconnectAsync(
            string id,
            bool revoke = true,
            short? index = null
        )
        {
            await using DbContext context = fixture.Open(index);
            bool found = await Writer.DisconnectAsync(id, context, revoke);
            await context.SaveChangesAsync();
            return found;
        }

        public async Task PassAsync(
            short? index = null,
            CancellationToken cancellationToken = default
        ) =>
            await Pass.RunAsync(
                await services
                    .GetRequiredService<MailboxGrantDatabases>()
                    .FindAsync(index, default),
                cancellationToken
            );

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            AuthenticationSubject subject
        ) =>
            await Erasure.EraseAsync(
                new(new(subject, "operator"), fixture.Clock.Now),
                default
            );

        public ValueTask DisposeAsync() => services.DisposeAsync();
    }

    private sealed class BareContext(DbContextOptions<BareContext> options)
        : DbContext(options);

    private sealed class Tag(short index)
    {
        public short Index { get; } = index;
    }
}

internal sealed class PlayedRevocation : IProviderTokenRevocation
{
    public ConcurrentQueue<ProviderTokenRevocationRequest> Calls { get; } = [];

    public ProviderTokenRevocationResult Result { get; set; } =
        new(ProviderTokenRevocationOutcome.Revoked);

    // Runs while the call is at the provider.
    public Func<CancellationToken, Task>? During { get; set; }

    public string[] Tokens => [.. Calls.Select(call => call.RevealToken())];

    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationRequest request,
        CancellationToken cancellationToken
    )
    {
        Calls.Enqueue(request);
        if (During is { } during)
        {
            await during(cancellationToken);
        }
        return Result;
    }
}

internal sealed class PlayedRenewal : IMailboxGrantRenewal
{
    public ConcurrentQueue<MailboxGrant> Grants { get; } = [];

    public Func<MailboxGrant, Exception?>? Failure { get; set; }

    public Task<MailboxRenewal> RenewAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken
    )
    {
        Grants.Enqueue(grant);
        return Failure?.Invoke(grant) is { } error
            ? Task.FromException<MailboxRenewal>(error)
            : Task.FromResult(
                new MailboxRenewal(
                    MailTokenAudience.Gmail,
                    "access",
                    DateTimeOffset.MaxValue
                )
            );
    }
}

internal sealed class PlayedAuthority : IMailConnectionAuthority
{
    public HashSet<string> Gone { get; } = [];

    // What the host turned off on every mailbox.
    public MailCapability Off { get; set; }

    public ConcurrentQueue<(string, short?, MailCapability)> Asked { get; } =
    [];

    public Task<MailConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        Asked.Enqueue((connectionId, databaseIndex, capability));
        return Task.FromResult(
            Gone.Contains(connectionId)
            || Off.HasFlag(capability) && Off != MailCapability.None
                ? null
                : new MailConnection(
                    connectionId,
                    1,
                    MailProvider.Gmail,
                    MailboxOwnership.User,
                    MailAuthentication.DelegatedOAuth,
                    "mailbox",
                    MailCapability.Send,
                    ["ada@example.test"]
                )
                {
                    DatabaseIndex = databaseIndex,
                }
        );
    }

    public Task EnsureCurrentAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}

// Writes what it hears next to the change, and can fail after it.
internal sealed class PlayedObserver : IMailboxGrantObserver
{
    public Func<Exception?>? Failure { get; set; }

    public Task OnChangedAsync(
        MailboxGrantChange change,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        context.Add(
            new HostNote
            {
                Id = Guid.NewGuid(),
                Text =
                    $"{change.ConnectionId} {change.DatabaseIndex} {change.ProviderId} {change.Outcome}",
            }
        );
        return Failure?.Invoke() is { } error
            ? Task.FromException(error)
            : Task.CompletedTask;
    }
}

internal sealed class PlayedProtector : ISecretProtector
{
    private readonly DataProtectionSecretProtector _inner = new(
        new EphemeralDataProtectionProvider()
    );

    // What a key store that fails throws: no answer, a key ring without keys,
    // a node that stops. None says that a key is lost.
    public static TheoryData<Type> Outages =>
        [
            typeof(TimeoutException),
            typeof(InvalidOperationException),
            typeof(ObjectDisposedException),
        ];

    // Runs before each read; an exception of it is an outage.
    public Action? OnRead { get; set; }

    // As Data Protection reports it.
    public void Fail(Type type) =>
        OnRead = () =>
            throw new CryptographicException(
                "key",
                (Exception)Activator.CreateInstance(type, "")!
            );

    public string Protect(SecretProtectionScope scope, string plaintext) =>
        _inner.Protect(scope, plaintext);

    public string Unprotect(SecretProtectionScope scope, string ciphertext)
    {
        OnRead?.Invoke();
        return _inner.Unprotect(scope, ciphertext);
    }
}

internal sealed class PlayedLog : ILoggerProvider, ILogger
{
    public ConcurrentQueue<string> Warnings { get; } = [];

    public ILogger CreateLogger(string categoryName) => this;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => logLevel == LogLevel.Warning;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    )
    {
        if (IsEnabled(logLevel))
        {
            Warnings.Enqueue(formatter(state, exception));
        }
    }

    public void Dispose() { }
}
