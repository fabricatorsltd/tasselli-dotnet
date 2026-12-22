using System.Collections.Immutable;
using System.Data.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;

namespace Tasselli.Benchmarks;

// The product side a Tasselli host must supply, kept as small as possible so
// the measurements show Tasselli's own cost: one users table, a resolver that
// does one indexed read, and principal facts with no roles and no read.
public sealed class BenchUser
{
    public Guid UserId { get; set; }
    public string Login { get; set; } = "";
}

public sealed class BenchDbContext(DbContextOptions<BenchDbContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<BenchUser>(user =>
        {
            user.ToTable("bench_users");
            user.HasKey(value => value.UserId);
            user.Property(value => value.Login).HasMaxLength(256);
            user.HasIndex(value => value.Login).IsUnique();
        });
        modelBuilder.ApplyConfiguration(new AuthenticationAccountConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationCredentialConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationChallengeConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionTokenConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration());
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
        modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
    }
}

public sealed class BenchResolver(IDbContextFactory<BenchDbContext> factory)
    : IAuthenticationAccountResolver
{
    public async Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    )
    {
        string normalized = login.Trim().ToLowerInvariant();
        await using BenchDbContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        Guid? id = await context
            .Set<BenchUser>()
            .AsNoTracking()
            .Where(user => user.Login == normalized)
            .Select(user => (Guid?)user.UserId)
            .FirstOrDefaultAsync(cancellationToken);
        return id is { } value ? new(IdentityBench.Authority, value) : null;
    }
}

public sealed class BenchFacts : IAuthenticationFactsSource
{
    public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuthenticationPrincipalFacts?>(new(subject, []));

    public Task<AuthenticationFacts?> GetAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuthenticationFacts?>(new(new(subject, [])));

    public Task<AuthenticationTenantFacts?> GetTenantAsync(
        AuthenticationSubject subject,
        string applicationId,
        string tenantId,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuthenticationTenantFacts?>(null);
}

// Counts every database command the app sends, for round trips per request.
public sealed class CommandCounter : DbCommandInterceptor
{
    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result
    )
    {
        BenchHost.CountDbCommand();
        return result;
    }

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        BenchHost.CountDbCommand();
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result
    )
    {
        BenchHost.CountDbCommand();
        return result;
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        BenchHost.CountDbCommand();
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<object> ScalarExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result
    )
    {
        BenchHost.CountDbCommand();
        return result;
    }

    public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result,
        CancellationToken cancellationToken = default
    )
    {
        BenchHost.CountDbCommand();
        return ValueTask.FromResult(result);
    }
}

// Counts the transaction round trips the command interceptor cannot see:
// commit, rollback and savepoints. BEGIN travels with the first command.
public sealed class TransactionCounter : DbTransactionInterceptor
{
    public override InterceptionResult TransactionCommitting(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result)
    {
        BenchHost.CountDbTransactionCommand();
        return result;
    }

    public override ValueTask<InterceptionResult> TransactionCommittingAsync(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
    {
        BenchHost.CountDbTransactionCommand();
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult TransactionRollingBack(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result)
    {
        BenchHost.CountDbTransactionCommand();
        return result;
    }

    public override ValueTask<InterceptionResult> TransactionRollingBackAsync(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
    {
        BenchHost.CountDbTransactionCommand();
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult CreatingSavepoint(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result)
    {
        BenchHost.CountDbTransactionCommand();
        return result;
    }

    public override ValueTask<InterceptionResult> CreatingSavepointAsync(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
    {
        BenchHost.CountDbTransactionCommand();
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult ReleasingSavepoint(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result)
    {
        BenchHost.CountDbTransactionCommand();
        return result;
    }

    public override ValueTask<InterceptionResult> ReleasingSavepointAsync(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
    {
        BenchHost.CountDbTransactionCommand();
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult RollingBackToSavepoint(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result)
    {
        BenchHost.CountDbTransactionCommand();
        return result;
    }

    public override ValueTask<InterceptionResult> RollingBackToSavepointAsync(DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
    {
        BenchHost.CountDbTransactionCommand();
        return ValueTask.FromResult(result);
    }
}

public static class IdentityBench
{
    public const string Authority = "bench";
    public const string Password = "bench-password-0001";

    public static string Login(int index) =>
        "user" + index.ToString("D6", System.Globalization.CultureInfo.InvariantCulture)
        + "@bench.test";

    // BENCH_LIMITS=shipped keeps every Tasselli default limit. raised (the
    // default for throughput runs) keeps each login, reset and email-link
    // limit's windows, so the limiter does the same work per request, and
    // raises each window's maximum to the ceiling of 1000, so a run measures
    // the work and not the limiter's 429.
    public static bool RaisedLimits =>
        !string.Equals(
            Environment.GetEnvironmentVariable("BENCH_LIMITS"),
            "shipped",
            StringComparison.OrdinalIgnoreCase
        );

    private static AttemptLimit Raise(AttemptLimit limit) =>
        limit with { Max = ActionLimits.MaximumPerWindow };

    private static ImmutableArray<AttemptLimit> Raise(ImmutableArray<AttemptLimit> limits) =>
        [.. limits.Select(Raise)];

    // Every run deletes sessions, tokens, limits, audit and detection rows, so
    // the apps refuse a database that is not named for the benchmark.
    public static string Connection()
    {
        string connection =
            Environment.GetEnvironmentVariable("BENCH_DB")
            ?? "Host=127.0.0.1;Port=55432;Username=postgres;Database=tasselli_bench;Maximum Pool Size=90";
        string? database = new Npgsql.NpgsqlConnectionStringBuilder(connection).Database;
        return database?.StartsWith("tasselli_bench", StringComparison.Ordinal) == true
            ? connection
            : throw new InvalidOperationException(
                "BENCH_DB must name a database that starts with tasselli_bench: every run deletes its rows."
            );
    }

    public static void AddServices(
        WebApplicationBuilder builder,
        Action<TasselliIdentityOptions>? identity = null
    )
    {
        IServiceCollection services = builder.Services;
        string connection = Connection();
        string home = Environment.GetEnvironmentVariable("BENCH_HOME") ?? AppContext.BaseDirectory;

        services.AddSingleton<CommandCounter>();
        services.AddSingleton<TransactionCounter>();
        services.AddDbContextFactory<BenchDbContext>(
            (provider, options) =>
                options
                    .UseNpgsql(connection)
                    .AddInterceptors(
                        provider.GetRequiredService<CommandCounter>(),
                        provider.GetRequiredService<TransactionCounter>()
                    )
        );
        services
            .AddDataProtection()
            .SetApplicationName("tasselli-bench")
            .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(home, "keys")));

        services.AddScoped<IAuthenticationAccountResolver, BenchResolver>();
        services.AddSingleton<IAuthenticationFactsSource, BenchFacts>();
        services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
        services.AddStrongAuthentication(options =>
        {
            options.Authority = Authority;
            options.Issuer = "Tasselli bench";
            options.Methods =
                StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery;
        });
        services.AddStrongAuthenticationStore<BenchDbContext>();
        byte[] partitionKey = Convert.FromBase64String(
            Environment.GetEnvironmentVariable("BENCH_LIMIT_KEY")
                ?? "dGFzc2VsbGktYmVuY2gtbGltaXQta2V5LW5vdC1zZWNyZXQ="
        );
        services.AddTasselliActionLimiter<BenchDbContext>(options =>
            options.PartitionKey = [.. partitionKey]
        );
        services.AddTasselliPasswordStore<BenchDbContext>();
        services.AddInteractiveSessions(options =>
        {
            options.Authority = Authority;
            options.ApplicationId = "tasselli-bench";
            // The longest access token, so the session runs need one sign in
            // per 15 minutes, and the most sessions per account.
            options.AccessLifetime = TimeSpan.FromMinutes(15);
            options.MaximumSessions = 100;
        });
        services.AddAuthentication(InteractiveSessionDefaults.Scheme);
        services.AddAuthorization();
        services.AddTasselliSessionHttp(options =>
        {
            options.BrowserOrigins = ["https://bench.test"];
            options.NativeClients =
            [
                new("bench", NativePlatform.Ios, "TEAM123456.test.tasselli.bench", [], []),
            ];
        });
        services.AddTasselliIdentity(options =>
        {
            options.LoginMethods = LoginMethods.Password;
            if (RaisedLimits)
            {
                PasswordCredentialOptions password = options.Password;
                password.LoginPairLimit = Raise(password.LoginPairLimit);
                password.LoginNameLimits = Raise(password.LoginNameLimits);
                password.NetworkLimit = Raise(password.NetworkLimit);
                password.ResetPairLimit = Raise(password.ResetPairLimit);
                password.ResetLoginLimits = Raise(password.ResetLoginLimits);
                password.ResetAccountLimits = Raise(password.ResetAccountLimits);
                password.ResetNetworkLimit = Raise(password.ResetNetworkLimit);
                TasselliEmailLinkOptions link = options.EmailLink;
                link.PairLimit = Raise(link.PairLimit);
                link.LoginLimits = Raise(link.LoginLimits);
                link.AccountLimits = Raise(link.AccountLimits);
                link.NetworkLimit = Raise(link.NetworkLimit);
            }
            identity?.Invoke(options);
        });
    }

    public static void MapRoutes(WebApplication app)
    {
        app.MapGet("/bench/empty", () => Results.Text("ok"));
        app.MapTasselliSessions();
        app.MapTasselliIdentity();
        app.MapTasselliLogin();
        app.MapTasselliPasswordRoutes();
        BenchHost.MapAdmin(app);
        BenchHost.AdminOnly(app.MapPost("/bench/reset", ResetAsync));
    }

    // Clears the state a run leaves behind (sessions, limiter counters,
    // continuations, challenges, intents, audit rows) so runs are independent.
    // Accounts, passwords and users stay.
    public static async Task<IResult> ResetAsync(IDbContextFactory<BenchDbContext> factory)
    {
        await using BenchDbContext context = await factory.CreateDbContextAsync();
        var counts = new Dictionary<string, int>(StringComparer.Ordinal)
        {
            ["tokens"] = await context.Set<InteractiveSessionTokenRecord>().ExecuteDeleteAsync(),
            ["rememberedFactors"] = await context.Set<RememberedFactorRecord>().ExecuteDeleteAsync(),
            ["sessions"] = await context.Set<InteractiveSessionRecord>().ExecuteDeleteAsync(),
            ["actionLimits"] = await context.Set<ActionLimitRecord>().ExecuteDeleteAsync(),
            ["continuations"] = await context.Set<LoginContinuationRecord>().ExecuteDeleteAsync(),
            ["challenges"] = await context.Set<AuthenticationChallengeRecord>().ExecuteDeleteAsync(),
            ["intents"] = await context.Set<OneTimeIntentRecord>().ExecuteDeleteAsync(),
            ["auditAccess"] = await context.Set<AuthenticationAuditAccessRecord>().ExecuteDeleteAsync(),
            ["audit"] = await context.Set<AuthenticationAuditRecord>().ExecuteDeleteAsync(),
        };
        return Results.Ok(counts);
    }

    // seed <accounts>: creates the schema and the accounts with Argon2id
    // passwords at the production parameters, in parallel. Idempotent.
    public static async Task<int> SeedAsync(WebApplication app, int accounts)
    {
        IDbContextFactory<BenchDbContext> factory = app.Services.GetRequiredService<
            IDbContextFactory<BenchDbContext>
        >();
        await using (BenchDbContext context = await factory.CreateDbContextAsync())
        {
            await context.Database.EnsureCreatedAsync();
        }
        HashSet<string> existing;
        await using (BenchDbContext context = await factory.CreateDbContextAsync())
        {
            existing = [.. await context.Set<BenchUser>().Select(user => user.Login).ToListAsync()];
        }
        List<BenchUser> missing = [];
        for (int i = 0; i < accounts; i++)
        {
            string login = Login(i);
            if (!existing.Contains(login))
            {
                missing.Add(
                    new BenchUser
                    {
                        UserId = Guid.CreateVersion7(),
                        Login = login,
                    }
                );
            }
        }
        Console.WriteLine($"seeding {missing.Count} of {accounts} accounts");
        int done = 0;
        await Parallel.ForEachAsync(
            missing,
            new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount },
            async (user, cancellationToken) =>
            {
                // The password first: a seed interrupted in between leaves an
                // account no login resolves to, and the next seed makes a new
                // one, rather than a login without a password.
                await using (AsyncServiceScope scope = app.Services.CreateAsyncScope())
                {
                    await scope
                        .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                        .SetPasswordAsync(
                            new(Authority, user.UserId),
                            Password,
                            "bench:seed",
                            FactorChangeSessionEffect.Preserve,
                            cancellationToken
                        );
                }
                await using (BenchDbContext context = await factory.CreateDbContextAsync(cancellationToken))
                {
                    context.Add(user);
                    await context.SaveChangesAsync(cancellationToken);
                }
                int count = Interlocked.Increment(ref done);
                if (count % 1000 == 0)
                {
                    Console.WriteLine($"  {count}");
                }
            }
        );
        return 0;
    }

    // Runs "seed N" when asked, otherwise starts the app. Returns an exit code.
    public static async Task<int> RunAsync(WebApplication app, string[] args)
    {
        if (args.Length >= 1 && args[0] == "seed")
        {
            int accounts = args.Length > 1 ? int.Parse(args[1], System.Globalization.CultureInfo.InvariantCulture) : 20000;
            return await SeedAsync(app, accounts);
        }
        await app.RunAsync();
        return 0;
    }
}
