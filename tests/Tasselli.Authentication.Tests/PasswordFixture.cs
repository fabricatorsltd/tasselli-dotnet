using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;

namespace Tasselli.Integrations.Tests;

// Separate from StrongAuthenticationTests.AuthenticationContext, which stays
// the 0.24 model without the password table.
internal sealed class PasswordContext(DbContextOptions<PasswordContext> options)
    : DbContext(options)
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
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessConfiguration()
        );
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
        modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
    }
}

internal sealed class PasswordContextFactory(
    DbContextOptions<PasswordContext> options
) : IDbContextFactory<PasswordContext>
{
    public PasswordContext CreateDbContext() => new(options);
}

internal sealed class PasswordFixture : IAsyncDisposable
{
    public const string Password = "correct horse battery";
    public const string Network = "198.51.100.7";

    private static readonly Lazy<string> Dummy = new(() =>
        new FastPasswordHasher().Hash(AuthenticationRules.Token())
    );

    private readonly bool _postgres;
    private readonly ServiceProvider _provider;
    private readonly IServiceScope _scope;

    public static string DummyHash => Dummy.Value;

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-passwords-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public AuthenticationSubject Subject { get; } =
        new("cloud", TestUserIds.Of("user-1"));
    public StrongAuthenticationTests.TestClock Clock { get; } = new();
    public IAuthenticationStateProtector StateProtector { get; } =
        new DataProtectionAuthenticationStateProtector(
            new EphemeralDataProtectionProvider()
        );
    public PasswordContextFactory Factory { get; }
    public EfStrongAuthenticationStore<PasswordContext> Store { get; }
    public SpyHasher Hasher { get; } = new(new FastPasswordHasher());
    public PasswordAuthority Authority { get; }
    public TestResolver Resolver { get; } = new();
    public InteractiveSessionService Sessions { get; }
    public PasswordCredentialService Passwords { get; }

    public IPasswordCredentialStore PasswordStore => Store;

    /// <summary>The fixture's own scope, which Passwords was resolved from.</summary>
    public IServiceProvider Services => _scope.ServiceProvider;

    public PasswordFixture(
        bool postgres = false,
        Action<PasswordCredentialOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        IInterceptor[]? interceptors = null
    )
    {
        _postgres = postgres;
        var options = new DbContextOptionsBuilder<PasswordContext>();
        options.AddInterceptors(interceptors ?? []);
        if (postgres)
        {
            TestServer.Use(options, "passwords", retry: true);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        Factory = new(options.Options);
        Store = new(Factory, StateProtector);
        Authority = new(
            new(
                Subject,
                "session-binding",
                Clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                0
            )
        );
        Resolver.Add("alice@example.com", Subject);

        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IDbContextFactory<PasswordContext>>(Factory);
        services.AddSingleton(StateProtector);
        services.AddSingleton<IPasswordHasher>(Hasher);
        services.AddSingleton<IStrongAuthenticationAuthority>(Authority);
        services.AddSingleton<IAuthenticationAccountResolver>(Resolver);
        services.AddStrongAuthentication(value =>
        {
            value.Authority = "cloud";
            value.Issuer = "Test product";
            value.Methods =
                StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery;
        });
        services.AddStrongAuthenticationStore<PasswordContext>();
        services.AddTasselliActionLimiter<PasswordContext>(value =>
            value.PartitionKey = [
                .. Enumerable.Range(1, 32).Select(i => (byte)i),
            ]
        );
        services.AddTasselliPasswordStore<PasswordContext>();
        services.AddTasselliPasswords(
            configure is null
                ? null
                : value =>
                {
                    value.DummyHash = DummyHash;
                    configure(value);
                }
        );
        more?.Invoke(services);
        if (configure is null)
        {
            // After the identity options, which refuse to undo a setting.
            services.PostConfigure<PasswordCredentialOptions>(value =>
                value.DummyHash ??= DummyHash
            );
        }
        _provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateScopes = true }
        );
        _scope = _provider.CreateScope();
        Passwords =
            _scope.ServiceProvider.GetRequiredService<PasswordCredentialService>();
        Sessions = new(
            Store,
            new SessionPrincipalSource(Subject),
            Options.Create(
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
        await using PasswordContext context = Factory.CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    /// <summary>A fresh scope, for concurrent callers.</summary>
    public IServiceScope NewScope() => _provider.CreateScope();

    public static SessionClient NewClient() =>
        new(SessionProfile.Browser, "browser", AuthenticationRules.Token());

    public Task SeedAsync(AuthenticationSubject? subject = null) =>
        Passwords.SetPasswordAsync(
            subject ?? Subject,
            Password,
            "test:seed",
            FactorChangeSessionEffect.Preserve
        );

    public Task<PasswordLoginResult> LoginAsync(
        string login = "alice@example.com",
        string password = Password,
        string? network = Network,
        SessionClient? client = null
    ) =>
        Passwords.VerifyLoginAsync(
            new(login, password, client ?? NewClient())
            {
                NetworkPartition = network,
            }
        );

    public async Task<int> AuditCountAsync(string code)
    {
        await using PasswordContext context = Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    public async Task<AuthenticationAccount> AccountAsync(
        AuthenticationSubject? subject = null
    ) => (await Store.ReadAsync(subject ?? Subject, default))!;

    /// <summary>Sets the session actor to the current account state.</summary>
    public async Task SessionActorAsync(
        AuthenticationAssurance assurance = AuthenticationAssurance.Primary
    )
    {
        AuthenticationAccount? account = await Store.ReadAsync(
            Subject,
            default
        );
        Authority.Actor = new(
            Subject,
            "session-binding",
            Clock.GetUtcNow().AddHours(-1),
            assurance,
            account?.SecurityVersion ?? 0
        );
    }

    public async ValueTask DisposeAsync()
    {
        _scope.Dispose();
        await _provider.DisposeAsync();
        if (_postgres)
        {
            await using PasswordContext context = Factory.CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else
        {
            File.Delete(Path);
        }
    }
}

internal sealed class PasswordAuthority(AuthenticationActor actor)
    : IStrongAuthenticationAuthority
{
    public AuthenticationActor Actor { get; set; } = actor;
    public AuthenticationAssurance LoginAssurance { get; set; } =
        AuthenticationAssurance.Primary;
    public AuthenticationAssurance StepUpAssurance { get; set; } =
        AuthenticationAssurance.Primary;

    public Task<AuthenticationActor> GetActorAsync(
        CancellationToken cancellationToken
    ) => Task.FromResult(Actor);

    public Task<AuthenticationPolicy> AuthorizeAsync(
        AuthenticationActor value,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            new AuthenticationPolicy(
                StrongAuthenticationMethods.Primary
                    | StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery,
                operation switch
                {
                    AuthenticationOperation.Login => LoginAssurance,
                    AuthenticationOperation.StepUp => StepUpAssurance,
                    _ => AuthenticationAssurance.MultiFactor,
                },
                false,
                true,
                TimeSpan.FromMinutes(10),
                "test-product"
            )
            {
                AllowStepUpFromExistingSession =
                    operation == AuthenticationOperation.StepUp,
            }
        );
}

internal sealed class TestResolver : IAuthenticationAccountResolver
{
    private readonly ConcurrentDictionary<
        string,
        AuthenticationSubject
    > _logins = new(StringComparer.OrdinalIgnoreCase);

    public ConcurrentQueue<string> Calls { get; } = new();

    public void Add(string login, AuthenticationSubject subject) =>
        _logins[login] = subject;

    public Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    )
    {
        Calls.Enqueue(login);
        return Task.FromResult(
            _logins.TryGetValue(login, out AuthenticationSubject? subject)
                ? subject
                : null
        );
    }
}

internal sealed class SpyHasher(IPasswordHasher inner) : IPasswordHasher
{
    private int _verifies;
    private int _supportChecks;

    public int Verifies => Volatile.Read(ref _verifies);
    public int SupportChecks => Volatile.Read(ref _supportChecks);
    public ConcurrentQueue<string> VerifiedHashes { get; } = new();
    public Action? OnVerify { get; set; }
    public ManualResetEventSlim? Block { get; set; }

    public string Hash(string password) => inner.Hash(password);

    public PasswordVerification Verify(string password, string expectedHash)
    {
        Interlocked.Increment(ref _verifies);
        VerifiedHashes.Enqueue(expectedHash);
        OnVerify?.Invoke();
        Block?.Wait(TimeSpan.FromSeconds(30));
        return inner.Verify(password, expectedHash);
    }

    public bool IsSupportedHash(string storedHash)
    {
        Interlocked.Increment(ref _supportChecks);
        return inner.IsSupportedHash(storedHash);
    }
}

// Argon2id at the lowest cost the production hasher accepts (m=4096, t=1,
// p=1), so a test host does not pay 19 MiB per hash. Verification and the
// cost ceilings are the production hasher's; only its rehash request for a
// value at exactly these parameters becomes Success.
internal sealed class FastPasswordHasher : IPasswordHasher
{
    private const string Parameters = "$argon2id$v=19$m=4096,t=1,p=1$";

    private readonly Argon2idPasswordHasher _production = new();

    public string Hash(string password) =>
        Argon2.Hash(
            new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                Password = Encoding.UTF8.GetBytes(password),
                Salt = RandomNumberGenerator.GetBytes(16),
                MemoryCost = 4096,
                TimeCost = 1,
                Lanes = 1,
                Threads = 1,
                HashLength = 32,
            }
        );

    public PasswordVerification Verify(string password, string expectedHash)
    {
        PasswordVerification result = _production.Verify(
            password,
            expectedHash
        );
        return
            result == PasswordVerification.SuccessRehashNeeded
            && expectedHash.StartsWith(Parameters, StringComparison.Ordinal)
            ? PasswordVerification.Success
            : result;
    }

    public bool IsSupportedHash(string storedHash) =>
        _production.IsSupportedHash(storedHash);
}
