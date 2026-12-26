using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Every table the recovery steps of the authentication stores change, with a
// row of the product that a password participant writes.
internal sealed class RecoveryStoresContext(
    DbContextOptions<RecoveryStoresContext> options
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
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
        modelBuilder.ApplyConfiguration(new OidcLoginIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ExternalLoginIntentConfiguration());
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
        modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
        modelBuilder.ApplyConfiguration(new ProviderGrantConfiguration());
        modelBuilder.Entity<ProductEpochRecord>(entity =>
        {
            entity.ToTable("product_epochs");
            entity.HasKey(row => row.Id);
            entity.Property(row => row.Id).ValueGeneratedNever();
            entity.Property(row => row.AccountKey).HasMaxLength(64);
        });
    }
}

// A context of the product that maps no table of Tasselli.
internal sealed class RecoveryProductContext(
    DbContextOptions<RecoveryProductContext> options
) : DbContext(options);

// Maps the accounts alone: neither their events nor the other tables.
internal sealed class RecoveryAccountsContext(
    DbContextOptions<RecoveryAccountsContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
}

// A database that went back in time, with the registrations of the stores as
// a host makes them. SQLite in memory, or a database of its own on the test
// server.
internal sealed class AuthenticationRecoveryFixture : IAsyncDisposable
{
    public const string Hash =
        "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new(
        "Data Source=:memory:"
    );
    private readonly bool _postgres;
    private readonly ServiceProvider _services;

    public ManualClock Clock { get; } = new();

    public LosableStateProtector State { get; } = new();

    public GrantProtector Secrets { get; } = new();

    public IDbContextFactory<RecoveryStoresContext> Factory =>
        _services.GetRequiredService<
            IDbContextFactory<RecoveryStoresContext>
        >();

    public AuthenticationRecoveryFixture(
        bool postgres = false,
        Action<IServiceCollection>? more = null
    )
    {
        _postgres = postgres;
        string server = postgres
            ? TestServer.ConnectionString(TestServer.NewDatabase("recovery"))
            : "";
        IServiceCollection services = new ServiceCollection()
            .AddSingleton<TimeProvider>(Clock)
            .AddSingleton<IAuthenticationStateProtector>(State)
            .AddSingleton<ISecretProtector>(Secrets)
            .AddSingleton<IPasswordHasher, FastPasswordHasher>()
            .AddDbContextFactory<RecoveryStoresContext>(options =>
            {
                if (postgres)
                {
                    TestServer.UseConnection(options, server, retry: true);
                }
                else
                {
                    options.UseSqlite(_connection);
                }
            })
            .AddEveryStore<RecoveryStoresContext>();
        more?.Invoke(services);
        _services = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateScopes = true }
        );
    }

    public async Task InitializeAsync()
    {
        await _connection.OpenAsync();
        await using RecoveryStoresContext context = await OpenAsync();
        await context.Database.EnsureCreatedAsync();
    }

    public Task<RecoveryStoresContext> OpenAsync() =>
        Factory.CreateDbContextAsync();

    public async Task<RecoveryStepResult> RunAsync(
        string step,
        RecoveryContext run
    )
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await Step(scope, step).RunAsync(run, default);
    }

    public async Task<DateTimeOffset?> NewestRowAsync(string step)
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await Step(scope, step).NewestRowAsync(default);
    }

    public async Task AddAsync(params IEnumerable<object> rows)
    {
        await using RecoveryStoresContext context = await OpenAsync();
        context.AddRange(rows);
        await context.SaveChangesAsync();
    }

    public async Task<int> CountAsync<T>(
        System.Linq.Expressions.Expression<Func<T, bool>>? filter = null
    )
        where T : class
    {
        await using RecoveryStoresContext context = await OpenAsync();
        return await context.Set<T>().CountAsync(filter ?? (_ => true));
    }

    public async Task<T> StoreAsync<TStore, T>(Func<TStore, Task<T>> call)
        where TStore : notnull
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await call(scope.ServiceProvider.GetRequiredService<TStore>());
    }

    public Task<AuthenticationAccount?> AccountAsync(
        AuthenticationSubject subject
    ) =>
        StoreAsync<IStrongAuthenticationStore, AuthenticationAccount?>(store =>
            store.ReadAsync(subject, default)
        );

    public Task<PasswordCredential?> PasswordAsync(
        AuthenticationSubject subject
    ) =>
        StoreAsync<IPasswordCredentialStore, PasswordCredential?>(store =>
            store.ReadAsync(subject, default)
        );

    public Task<PasswordWriteStatus> WriteAsync(PasswordWrite write) =>
        StoreAsync<IPasswordCredentialStore, PasswordWriteStatus>(store =>
            store.WriteAsync(write, default)
        );

    // An account with each factor, signed in at the instant of the clock.
    public async Task<AuthenticationSubject> AddAccountAsync(string name)
    {
        AuthenticationSubject subject = new("cloud", TestUserIds.Of(name));
        DateTimeOffset now = Clock.GetUtcNow();
        Assert.True(
            await StoreAsync<IStrongAuthenticationStore, bool>(store =>
                store.TryCommitAsync(
                    new(
                        AuthenticationRules.Empty(subject) with
                        {
                            Totp = new("totp", "Phone", "secret", 0, now),
                            Passkeys =
                            [
                                new(
                                    "passkey-" + name,
                                    "Laptop",
                                    "public",
                                    now,
                                    0,
                                    [],
                                    true,
                                    false,
                                    false,
                                    "",
                                    ""
                                ),
                            ],
                            RecoveryHashes = ["recovery"],
                        },
                        -1,
                        null,
                        now,
                        1,
                        "Authentication.SubjectInitialized"
                    ),
                    default
                )
            )
        );
        return subject;
    }

    public async Task<AuthenticationSubject> AddPasswordAsync(string name)
    {
        AuthenticationSubject subject = await AddAccountAsync(name);
        Assert.Equal(
            PasswordWriteStatus.Written,
            await WriteAsync(
                new(subject, PasswordWriteKind.Set, Hash, Clock.GetUtcNow())
            )
        );
        return subject;
    }

    public async ValueTask DisposeAsync()
    {
        if (_postgres)
        {
            await using RecoveryStoresContext context = await OpenAsync();
            await context.Database.EnsureDeletedAsync();
        }
        await _services.DisposeAsync();
        await _connection.DisposeAsync();
    }

    private static IRecoveryStep Step(AsyncServiceScope scope, string name) =>
        scope
            .ServiceProvider.GetServices<IRecoveryStep>()
            .Single(step => step.Name == "tasselli." + name);
}

internal static class RecoveryStores
{
    public static IServiceCollection AddEveryStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext =>
        services
            .AddSingleton<IProviderTokenRevocation, GrantRevocation>()
            .AddStrongAuthenticationStore<TContext>()
            .AddTasselliPasswordStore<TContext>()
            .AddTasselliLoginContinuationStore<TContext>()
            .AddTasselliOidcLoginIntentStore<TContext>()
            .AddTasselliExternalLoginIntentStore<TContext>()
            .AddTasselliOneTimeIntentStore<TContext>()
            .AddTasselliActionConfirmationStore<TContext>()
            .AddTasselliAccessStore<TContext>()
            .AddTasselliProviderGrantStore<TContext>();
}

// Data Protection that loses the keys of some values: every one, or those of
// the purposes a test names.
internal sealed class LosableStateProtector : IAuthenticationStateProtector
{
    private readonly DataProtectionAuthenticationStateProtector _inner = new(
        new EphemeralDataProtectionProvider()
    );

    public bool Lost { get; set; }

    public HashSet<string> LostPurposes { get; } = [];

    // Another key ring for the reads.
    public IAuthenticationStateProtector? Ring { get; set; }

    public int Reads { get; private set; }

    public string Protect(string purpose, string plaintext) =>
        _inner.Protect(purpose, plaintext);

    public string Unprotect(string purpose, string protectedValue)
    {
        Reads++;
        return Lost || LostPurposes.Contains(purpose)
            ? throw new System.Security.Cryptography.CryptographicException(
                "The key ring has no such key."
            )
            : (Ring ?? _inner).Unprotect(purpose, protectedValue);
    }
}
