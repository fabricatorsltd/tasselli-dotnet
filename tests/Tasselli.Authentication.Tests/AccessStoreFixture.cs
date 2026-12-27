using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

internal sealed class AccessStoreContext(
    DbContextOptions<AccessStoreContext> options,
    bool chain,
    bool accessContext = false,
    bool ignoreCase = false
) : DbContext(options)
{
    // The tenant columns compare as on SQL Server, in SQLite.
    public bool IgnoreCase { get; } = ignoreCase;

    public bool Chain { get; } = chain;

    public bool AccessContext { get; } = accessContext;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
        modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessSourceConfiguration()
        );
        if (IgnoreCase)
        {
            modelBuilder
                .Entity<NetworkZoneRecord>()
                .Property(row => row.TenantId)
                .UseCollation("NOCASE");
            modelBuilder
                .Entity<AccessRuleRecord>()
                .Property(row => row.TenantId)
                .UseCollation("NOCASE");
        }
        if (Chain)
        {
            modelBuilder.ApplyTasselliAccessChainTables();
        }
        if (AccessContext)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccessContextConfiguration()
            );
        }
    }
}

internal sealed class AccessStoreCacheKeyFactory : IModelCacheKeyFactory
{
    public object Create(DbContext context, bool designTime) =>
        (
            context.GetType(),
            context is AccessStoreContext { Chain: true },
            context is AccessStoreContext { AccessContext: true },
            context is AccessStoreContext { IgnoreCase: true },
            designTime
        );
}

// The access policy store over its own database: SQLite by default,
// PostgreSQL or SQL Server when the test server is configured.
internal sealed class AccessStoreFixture
    : IDbContextFactory<AccessStoreContext>,
        IAsyncDisposable
{
    public const string Tenant = "tenant-1";

    private readonly DbContextOptions<AccessStoreContext> _options;
    private readonly bool _chain;
    private readonly bool _accessContext;

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-access-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public SteppingClock Clock { get; } = new() { Now = Start };

    // A host zone tenants may use and one they may not.
    public AccessPolicySnapshot Host { get; }

    public IAuthenticationStateProtector Protector { get; } =
        new DataProtectionAuthenticationStateProtector(
            new EphemeralDataProtectionProvider()
        );

    // Fails the commit of a transaction while FailCommit is set.
    public bool FailCommit { get; set; }

    // Set before InitializeAsync.
    public bool IgnoreCase { get; init; }

    public int CommitFailures { get; private set; }

    // Makes every context creation fail, as a store that is down does.
    public bool Down { get; set; }

    public int Creates { get; private set; }

    // Called at every context creation; an exception it returns is thrown,
    // as a store that fails in a chosen way does.
    public Func<Exception?>? Failure { get; set; }

    // Fails every rollback to a savepoint while set, as a transaction that
    // is already gone does.
    public bool FailSavepointRollback { get; set; }

    // The text of every command sent while LogCommands is set.
    public bool LogCommands { get; set; }

    public ConcurrentQueue<string> Commands { get; } = new();

    public static DateTimeOffset Start => Now;

    public AccessChangeContext ByStaff { get; } =
        new(AccessPolicyTestSupport.Staff);

    public string StaffKey { get; } =
        AuthenticationRules.SubjectKey(AccessPolicyTestSupport.Staff);

    public string Authority { get; } = AuthenticationRules.Hash("authority");

    public AccessStoreFixture(
        bool postgres,
        bool chain = false,
        NetworkZone[]? hostZones = null,
        bool accessContext = false,
        params IInterceptor[] interceptors
    )
    {
        Postgres = postgres;
        _chain = chain;
        _accessContext = accessContext;
        var options = new DbContextOptionsBuilder<AccessStoreContext>();
        options.AddInterceptors(new CommitFailure(this), new CommandLog(this));
        options.AddInterceptors(interceptors);
        if (postgres)
        {
            TestServer.Use(options, "access");
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options
            .ReplaceService<IModelCacheKeyFactory, AccessStoreCacheKeyFactory>()
            .Options;
        Host = AccessPolicySnapshot.Create(
            [
                .. hostZones
                    ??
                    [
                        Zone("hq", "198.51.100.0/24", referable: true),
                        Zone("secret", "192.0.2.0/24"),
                    ],
            ],
            [],
            [],
            null,
            Options(),
            Clock.Now
        );
    }

    public AccessStoreContext CreateDbContext()
    {
        Creates++;
        if (Down)
        {
            throw new InvalidOperationException("The store is down.");
        }
        if (Failure?.Invoke() is { } failure)
        {
            throw failure;
        }
        return new(_options, _chain, _accessContext, IgnoreCase);
    }

    public async Task InitializeAsync()
    {
        bool down = Down;
        Down = false;
        await using AccessStoreContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
        Down = down;
    }

    public EfAccessPolicyStore<AccessStoreContext> Store(
        bool resolver = true,
        IAccessContextObserver? observer = null,
        AccessPolicySnapshot? host = null,
        IAccessZoneSource? source = null,
        TimeProvider? time = null,
        IAccessContextAccessor? accessor = null,
        ISecuritySignalWriter? signals = null,
        AccessContextOptions? context = null,
        IAuthenticationStateProtector? protector = null
    ) =>
        new(
            this,
            host ?? Host,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "authority",
                    ApplicationId = "app",
                }
            ),
            protector ?? Protector,
            resolver
                ? new FakeResolver(_ => ValueTask.FromResult<string?>("IT"))
                : null,
            source,
            time ?? Clock,
            accessor
                ?? (
                    observer is null && context is null
                        ? null
                        : new AccessContextAccessor()
                ),
            context is null
                ? null
                : Microsoft.Extensions.Options.Options.Create(context),
            observer is null ? null : new[] { observer },
            null,
            null,
            signals
        );

    // Without a code: every event except the standing block snapshot that the
    // hosted work writes at start, which no test of a change expects.
    public async Task<List<AuditRow>> EventsAsync(string? code = null)
    {
        await using AccessStoreContext context = CreateDbContext();
        var rows = await (
            from audit in context.Set<AuthenticationAuditRecord>()
            join detail in context.Set<AuthenticationAuditAccessRecord>()
                on audit.Id equals detail.AuditId
            where
                code == null
                    ? audit.EventCode != "Authentication.StandingBlocksSnapshot"
                    : audit.EventCode == code
            orderby audit.OccurredUtcTicks, audit.Id
            select new { audit, detail }
        )
            .AsNoTracking()
            .ToListAsync();
        return [.. rows.Select(row => (row.audit, row.detail))];
    }

    public async Task<int> CountAsync<T>()
        where T : class
    {
        await using AccessStoreContext context = CreateDbContext();
        return await context.Set<T>().CountAsync();
    }

    public async Task<List<NetworkZoneRecord>> ZoneRowsAsync()
    {
        await using AccessStoreContext context = CreateDbContext();
        return await context
            .Set<NetworkZoneRecord>()
            .AsNoTracking()
            .OrderBy(row => row.Kind)
            .ThenBy(row => row.ZoneId)
            .ToListAsync();
    }

    public async Task<List<AccessRuleRecord>> RuleRowsAsync(string? kind = null)
    {
        await using AccessStoreContext context = CreateDbContext();
        return await context
            .Set<AccessRuleRecord>()
            .AsNoTracking()
            .Where(row => kind == null || row.Kind == kind)
            .OrderBy(row => row.RuleId)
            .ToListAsync();
    }

    // Rows written without the store, as a deploy or a failed validation
    // would leave them.
    public async Task AddRowsAsync(params object[] rows)
    {
        await using AccessStoreContext context = CreateDbContext();
        context.AddRange(rows);
        await context.SaveChangesAsync();
    }

    public NetworkZoneRecord BlockRow(string id, DateTimeOffset? expires) =>
        new()
        {
            AuthorityHash = Authority,
            TenantId = "",
            Kind = "block",
            ZoneId = id,
            Networks = "[\"203.0.113.1\"]",
            Reason = "seeded",
            ExpiresUtcTicks = expires?.UtcTicks,
            Permanent = expires is null,
            Version = 1,
            UpdatedUtcTicks = Start.UtcTicks,
        };

    public AccessRuleRecord RuleRow(string id, string json) =>
        new()
        {
            AuthorityHash = Authority,
            TenantId = Tenant,
            RuleId = id,
            Kind = "rule",
            RuleJson = json,
            Version = 1,
            UpdatedUtcTicks = Start.UtcTicks,
        };

    public async ValueTask DisposeAsync()
    {
        Down = false;
        if (Postgres)
        {
            await using AccessStoreContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else if (File.Exists(Path))
        {
            File.Delete(Path);
        }
    }

    private sealed class CommitFailure(AccessStoreFixture fixture)
        : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            if (fixture.FailCommit)
            {
                fixture.CommitFailures++;
                throw new InvalidOperationException("Injected commit failure.");
            }
            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult> RollingBackToSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) =>
            fixture.FailSavepointRollback
                ? throw new InvalidOperationException(
                    "Injected savepoint rollback failure."
                )
                : ValueTask.FromResult(result);
    }

    private sealed class CommandLog(AccessStoreFixture fixture)
        : DbCommandInterceptor
    {
        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Log(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Log(command);
            return ValueTask.FromResult(result);
        }

        private void Log(DbCommand command)
        {
            if (fixture.LogCommands)
            {
                fixture.Commands.Enqueue(command.CommandText);
            }
        }
    }
}

// Every reading moves the clock on by a millisecond, so events written one
// after the other have distinct, ordered instants.
internal sealed class SteppingClock : TimeProvider
{
    private long _ticks;

    public DateTimeOffset Now
    {
        get => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref _ticks, value.UtcTicks);
    }

    public override DateTimeOffset GetUtcNow() =>
        new(
            Interlocked.Add(ref _ticks, TimeSpan.TicksPerMillisecond)
                - TimeSpan.TicksPerMillisecond,
            TimeSpan.Zero
        );
}
