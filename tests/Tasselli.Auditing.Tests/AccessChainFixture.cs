using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Integrations.Tests;

internal abstract class AccessChainContextBase(
    DbContextOptions options,
    bool accessContext
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationChallengeConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        if (accessContext)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccessContextConfiguration()
            );
        }
        modelBuilder.ApplyTasselliAccessChainTables();
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditInspectionConfiguration()
        );
    }
}

internal sealed class AccessChainContext(
    DbContextOptions<AccessChainContext> options
) : AccessChainContextBase(options, true);

internal sealed class AccessChainOnlyContext(
    DbContextOptions<AccessChainOnlyContext> options
) : AccessChainContextBase(options, false);

// Fails the commit of a login after every INSERT of its transaction ran.
internal sealed class AccessChainFailure : DbTransactionInterceptor
{
    public bool Enabled { get; set; }

    public bool Fired { get; private set; }

    public override ValueTask<InterceptionResult> TransactionCommittingAsync(
        System.Data.Common.DbTransaction transaction,
        TransactionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            Enabled
            && eventData
                .Context!.ChangeTracker.Entries<AuthenticationAuditRecord>()
                .Any(entry =>
                    entry.Entity.EventCode == "Authentication.SessionCreated"
                )
            && eventData
                .Context.ChangeTracker.Entries<AuthenticationAuditChainRecord>()
                .Any()
        )
        {
            Fired = true;
            throw new InvalidOperationException("Injected commit failure.");
        }
        return ValueTask.FromResult(result);
    }
}

// Chains Target through its own context just before the backfill's first
// batched save, so that save hits a duplicate key.
internal sealed class BackfillRace : SaveChangesInterceptor
{
    public AuthenticationAuditRecord? Target { get; set; }

    public IDbContextFactory<AccessChainContext>? Factory { get; set; }

    public bool Fired { get; private set; }

    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            !Fired
            && Target is { } target
            && Factory is { } factory
            && eventData
                .Context!.ChangeTracker.Entries<AuthenticationAuditChainRecord>()
                .Count() > 1
        )
        {
            Fired = true;
            await using AccessChainContext other =
                await factory.CreateDbContextAsync(cancellationToken);
            other.AddRange(
                new AuthenticationAuditChainRecord
                {
                    AuditId = target.Id,
                    ChainId = "Access:other",
                    OccurredUtcTicks = target.OccurredUtcTicks,
                    ContentHash = new string('0', 64),
                },
                new AccessPendingRecord
                {
                    AuditId = target.Id,
                    ChainId = "Access:other",
                    OccurredUtcTicks = target.OccurredUtcTicks,
                }
            );
            await other.SaveChangesAsync(cancellationToken);
        }
        return result;
    }
}

internal static class AccessChainFixture
{
    public static AccessChainFixture<AccessChainContext> WithContext(
        bool postgres = false,
        Action<AccessChainOptions>? chain = null,
        IAuditPartitionResolver? resolver = null
    ) => new(options => new(options), postgres, true, chain, resolver);

    public static AccessChainFixture<AccessChainOnlyContext> WithoutContext(
        bool postgres = false
    ) => new(options => new(options), postgres, false, null, null);
}

internal sealed class AccessChainFixture<TContext>
    : IDbContextFactory<TContext>,
        IAsyncDisposable
    where TContext : DbContext
{
    private readonly bool _postgres;
    private readonly Func<DbContextOptions<TContext>, TContext> _create;
    private SessionClient? _client;

    /// <summary>The options of the fixture's database, for a test that adds an interceptor of its own.</summary>
    public DbContextOptions<TContext> Options { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-chain-" + Guid.NewGuid().ToString("N") + ".db"
        );
    public AuthenticationSubject Subject { get; } =
        new("cloud", TestUserIds.Of("user-1"));
    public StrongAuthenticationTests.TestClock Clock { get; } = new();
    public AccessChainFailure Failure { get; } = new();
    public BackfillRace Race { get; } = new();
    public AccessContextOptions AccessOptions { get; }
    public AccessChainOptions ChainOptions { get; }
    public IAuthenticationStateProtector StateProtector { get; } =
        new DataProtectionAuthenticationStateProtector(
            new EphemeralDataProtectionProvider()
        );
    public EfStrongAuthenticationStore<TContext> Store { get; }
    public AccessChainMaintenance<TContext> Maintenance { get; }
    public StrongAuthenticationTests.TestAuthority Authority { get; }
    public StrongAuthenticationService Primary { get; }
    public InteractiveSessionService Sessions { get; }
    public PemAuditCheckpointSigner Signer { get; }
    public EfAccessChainSource<TContext> Source { get; }

    public AccessChainFixture(
        Func<DbContextOptions<TContext>, TContext> create,
        bool postgres,
        bool accessContext,
        Action<AccessChainOptions>? chain,
        IAuditPartitionResolver? resolver
    )
    {
        _postgres = postgres;
        _create = create;
        var options = new DbContextOptionsBuilder<TContext>();
        if (postgres)
        {
            TestServer.Use(options, "chain", retry: true);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        Options = options.AddInterceptors(Failure, Race).Options;
        AccessOptions = new()
        {
            CaptureIpAddress = true,
            CaptureUserAgent = true,
        };
        ChainOptions = new();
        chain?.Invoke(ChainOptions);
        Store = new(
            this,
            StateProtector,
            accessContext ? new AccessContextAccessor() : null,
            Microsoft.Extensions.Options.Options.Create(AccessOptions),
            [],
            Clock,
            resolver,
            Microsoft.Extensions.Options.Options.Create(ChainOptions)
        );
        Maintenance = new(
            this,
            StateProtector,
            Microsoft.Extensions.Options.Options.Create(ChainOptions),
            Clock,
            accessContext ? new AccessContextAccessor() : null,
            Microsoft.Extensions.Options.Options.Create(AccessOptions),
            resolver
        );
        Authority = new(
            new(
                Subject,
                "binding",
                Clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                0
            )
        );
        Authority.Policy = Authority.Policy with
        {
            Methods =
                Authority.Policy.Methods | StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        Primary = new(
            Store,
            Authority,
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = Subject.Authority,
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Primary,
                }
            ),
            Clock
        );
        Sessions = new(
            Store,
            new SessionPrincipalSource(Subject),
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            Clock
        );
        Signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", SigningKey())],
            }
        );
        Source = new(this);
    }

    public TContext CreateDbContext() => _create(Options);

    public async Task InitializeAsync()
    {
        await using TContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public IDisposable BeginRequest(string? ip, string? agent) =>
        AccessContextAccessor.Begin(AccessOptions, Clock, ip, agent);

    public async Task<SessionGrant> LoginAsync()
    {
        _client = new SessionClient(
            SessionProfile.Browser,
            "browser",
            AuthenticationRules.Token()
        );
        Authority.Actor = Authority.Actor with
        {
            SessionBinding = _client.Binding,
        };
        AuthenticationTicket proof = await Primary.CompletePrimaryLoginAsync();
        return await Sessions.LoginWithInformationAsync(
            Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            _client,
            null
        );
    }

    public Task<SessionGrant> RefreshAsync(SessionGrant grant)
    {
        Clock.Advance(TimeSpan.FromMinutes(1));
        return Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            new(grant.Session.Profile, grant.Session.ClientId, grant.Binding)
        );
    }

    public Task FailAsync() =>
        Store.RecordLoginFailureAsync(
            Subject.Authority,
            Subject,
            "Authentication.EmailLinkRejected",
            Clock.GetUtcNow(),
            default
        );

    public async Task<int> BackfillAsync() =>
        (await Maintenance.BackfillAccessChainAsync()).Chained;

    public Task<long> SealAsync(string chainId = "Access:default") =>
        new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 2 },
            Signer,
            [],
            Clock
        ).SealAsync(Source, chainId, "sealer-a", CancellationToken.None);

    /// <summary>Signs a checkpoint at the head now; null when refused.</summary>
    public Task<AuditCheckpoint?> SignHeadAsync(
        string chainId = "Access:default"
    ) =>
        new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1 },
            Signer,
            [],
            Clock
        ).CheckpointAsync(Source, chainId, CancellationToken.None);

    public Task<AuditVerificationReport> VerifyAsync(
        string chainId = "Access:default"
    ) =>
        new AuditChainVerifier([]).VerifySourceAsync(
            Source,
            chainId,
            Signer.PublicKeys
        );

    public async Task<List<AuthenticationAuditRecord>> AuditsAsync()
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .OrderBy(row => row.OccurredUtcTicks)
            .ThenBy(row => row.Id)
            .ToListAsync();
    }

    public async Task<AuthenticationAuditChainRecord> ChainAsync(Guid auditId)
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditChainRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.AuditId == auditId);
    }

    public async Task<List<AuthenticationAccessContextRecord>> ContextsAsync()
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAccessContextRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SessionLoginInformation>> HistoryClientsAsync(
        AuthenticationSubject subject,
        string actorKey
    ) =>
        [
            .. (
                await Store.ListAsync(
                    subject,
                    new(
                        (CursorRequest)
                            PaginationParser
                                .Parse(
                                    new PaginationInput(Limit: 100),
                                    new PaginationPolicy(
                                        PaginationMode.Cursor,
                                        PaginationModes.Cursor,
                                        10,
                                        100
                                    )
                                )
                                .Value
                    ),
                    default
                )
            )
                .Items.Where(item => item.ActorKey == actorKey)
                .Select(item => item.Client)
                .OfType<SessionLoginInformation>(),
        ];

    public async Task<int> PendingCountAsync()
    {
        await using TContext context = CreateDbContext();
        return await context.Set<AccessPendingRecord>().CountAsync();
    }

    public async Task<int> CountAsync(string code)
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    public async ValueTask DisposeAsync()
    {
        if (_postgres)
        {
            await using TContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        Signer.Dispose();
        if (!_postgres && File.Exists(Path))
        {
            File.Delete(Path);
        }
    }

    // The same throwaway P-256 key as AuditFixture.Pem, kept here so the
    // authentication tests that share this fixture need no audit store.
    private static string SigningKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportECPrivateKeyPem();
    }
}
