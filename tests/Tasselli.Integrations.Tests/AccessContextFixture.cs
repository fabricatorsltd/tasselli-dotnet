using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Integrations.Tests;

internal sealed class AccessContextContext(
    DbContextOptions<AccessContextContext> options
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
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccessContextConfiguration()
        );
    }
}

internal sealed class AccessContextFixture : IAsyncDisposable
{
    private readonly bool _postgres;

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-access-" + Guid.NewGuid().ToString("N") + ".db"
        );
    public AuthenticationSubject Subject { get; } =
        new("cloud", TestUserIds.Of("user-1"));
    public AuthenticationSubject Other { get; } =
        new("cloud", TestUserIds.Of("user-2"));
    public StrongAuthenticationTests.TestClock Clock { get; } = new();
    public AccessContextFailure Failure { get; } = new();
    public AccessContextFactory Factory { get; }
    public AccessContextOptions Options { get; }
    public IAuthenticationStateProtector StateProtector { get; } =
        new DataProtectionAuthenticationStateProtector(
            new EphemeralDataProtectionProvider()
        );
    public EfStrongAuthenticationStore<AccessContextContext> Store { get; }
    public StrongAuthenticationTests.TestAuthority Authority { get; }
    public StrongAuthenticationService Primary { get; }
    public InteractiveSessionService Sessions { get; }

    public AccessContextFixture(
        bool postgres = false,
        Action<AccessContextOptions>? configure = null,
        IAccessContextObserver[]? observers = null
    )
    {
        _postgres = postgres;
        var options = new DbContextOptionsBuilder<AccessContextContext>();
        if (postgres)
        {
            TestServer.Use(options, "access", retry: true);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        Factory = new(options.AddInterceptors(Failure).Options);
        Options = new()
        {
            CaptureIpAddress = true,
            CaptureUserAgent = true,
            CaptureClientLabels = true,
            CaptureLocation = true,
        };
        configure?.Invoke(Options);
        Store = new(
            Factory,
            StateProtector,
            new AccessContextAccessor(),
            Microsoft.Extensions.Options.Options.Create(Options),
            observers ?? [],
            Clock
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
                    Methods =
                        StrongAuthenticationMethods.Primary
                        | StrongAuthenticationMethods.Totp,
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
    }

    public async Task InitializeAsync()
    {
        await using AccessContextContext context = Factory.CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public IDisposable BeginRequest(string? ip, string? agent) =>
        AccessContextAccessor.Begin(Options, Clock, ip, agent);

    public SessionLoginInformation FullInformation() =>
        new(
            "client-supplied agent",
            "203.0.113.1",
            "test device",
            "1.2.3",
            new(45.123456, 9.987654, 20, Clock.GetUtcNow(), true)
            {
                ConsentReference = "consent-2026-01",
            }
        );

    public async Task<SessionGrant> LoginAsync(
        SessionLoginInformation? information
    )
    {
        var client = new SessionClient(
            SessionProfile.Browser,
            "browser",
            AuthenticationRules.Token()
        );
        Authority.Actor = Authority.Actor with
        {
            SessionBinding = client.Binding,
        };
        AuthenticationTicket proof = await Primary.CompletePrimaryLoginAsync();
        return await Sessions.LoginWithInformationAsync(
            Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            information
        );
    }

    public Task FailAsync(AuthenticationSubject subject) =>
        Store.RecordLoginFailureAsync(
            subject.Authority,
            subject,
            "Authentication.EmailLinkRejected",
            Clock.GetUtcNow(),
            default
        );

    public async Task<IReadOnlyList<AccessHistoryItem>> HistoryAsync() =>
        (
            await Store.ListAsync(
                Subject,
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
        ).Items;

    public async Task<
        List<AuthenticationAccessContextRecord>
    > ContextRowsAsync()
    {
        await using AccessContextContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAccessContextRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<AuthenticationAccessContextRecord> ContextRowAsync(
        string code
    )
    {
        await using AccessContextContext context = Factory.CreateDbContext();
        Guid id = await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.EventCode == code)
            .Select(row => row.Id)
            .SingleAsync();
        return await context
            .Set<AuthenticationAccessContextRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.AuditId == id);
    }

    public async Task<bool> AuditExistsAsync(Guid id)
    {
        await using AccessContextContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AnyAsync(row => row.Id == id);
    }

    public async Task<int> AuditCountAsync(string code)
    {
        await using AccessContextContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    public async ValueTask DisposeAsync()
    {
        if (_postgres)
        {
            await using AccessContextContext context =
                Factory.CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else
        {
            File.Delete(Path);
        }
    }
}

internal sealed class AccessContextFactory(
    DbContextOptions<AccessContextContext> options
) : IDbContextFactory<AccessContextContext>
{
    public AccessContextContext CreateDbContext() => new(options);
}

// Fails the commit of a login after both INSERTs ran in its transaction.
internal sealed class AccessContextFailure : DbTransactionInterceptor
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
                .Context.ChangeTracker.Entries<AuthenticationAccessContextRecord>()
                .Any()
        )
        {
            Fired = true;
            throw new InvalidOperationException("Injected commit failure.");
        }
        return ValueTask.FromResult(result);
    }
}
