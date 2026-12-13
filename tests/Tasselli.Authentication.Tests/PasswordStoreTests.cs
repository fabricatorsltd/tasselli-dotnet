using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed class PasswordStoreTests
{
    private static readonly Argon2idPasswordHasher Hasher = new();

    [Fact]
    public async Task SetAndResetBumpVersionsAndResetChecksTheCredentialVersion()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationAccount set = await f.AccountAsync();

        PasswordWriteStatus stale = await f.PasswordStore.WriteAsync(
            Write(f, PasswordWriteKind.Reset) with
            {
                ExpectedCredentialVersion = set.CredentialVersion - 1,
            },
            default
        );
        PasswordWriteStatus reset = await f.PasswordStore.WriteAsync(
            Write(f, PasswordWriteKind.Reset) with
            {
                ExpectedCredentialVersion = set.CredentialVersion,
                SessionEffect = FactorChangeSessionEffect.RevokeAll,
            },
            default
        );

        AuthenticationAccount after = await f.AccountAsync();
        Assert.Equal(1, set.CredentialVersion);
        Assert.Equal(PasswordWriteStatus.Conflict, stale);
        Assert.Equal(PasswordWriteStatus.Written, reset);
        Assert.Equal(2, after.CredentialVersion);
        Assert.Equal(set.SecurityVersion + 1, after.SecurityVersion);
        Assert.Equal(
            1,
            (await f.PasswordStore.ReadAsync(f.Subject, default))!.Version
        );
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.PasswordReset")
        );
    }

    [Fact]
    public async Task ImportIntoAnEmptySlotKeepsOutstandingProofsAndVersions()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        SessionClient client = PasswordFixture.NewClient();
        f.Authority.Actor = new(
            f.Subject,
            client.Binding,
            f.Clock.GetUtcNow(),
            AuthenticationAssurance.Primary,
            0
        );
        AuthenticationTicket proof = await Service(f)
            .CompletePrimaryLoginAsync();
        AuthenticationAccount before = await f.AccountAsync();
        string hash = Hasher.Hash(PasswordFixture.Password);

        PasswordImportStatus imported = await f.Passwords.ImportAsync(
            f.Subject,
            hash,
            "lab:password-backfill"
        );
        PasswordImportStatus again = await f.Passwords.ImportAsync(
            f.Subject,
            hash,
            "lab:password-backfill"
        );
        PasswordImportStatus other = await f.Passwords.ImportAsync(
            f.Subject,
            Hasher.Hash("a different passphrase"),
            "lab:password-backfill"
        );

        AuthenticationAccount after = await f.AccountAsync();
        Assert.Equal(PasswordImportStatus.Imported, imported);
        Assert.Equal(PasswordImportStatus.Unchanged, again);
        Assert.Equal(PasswordImportStatus.Skipped, other);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        Assert.Equal(before.SecurityVersion, after.SecurityVersion);
        Assert.Single(after.Completions);
        Assert.Equal(before.Completions.Single(), after.Completions.Single());
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.PasswordImported")
        );
        await f.Sessions.LoginAsync(
            f.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
    }

    [Fact]
    public async Task ReplaceImportThatChangesTheHashActsAsASet()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationAccount before = await f.AccountAsync();
        string current = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!.Hash;

        Assert.Equal(
            PasswordImportStatus.Unchanged,
            await f.Passwords.ImportAsync(
                f.Subject,
                current,
                "lab:password-backfill",
                PasswordImportMode.Replace
            )
        );
        Assert.Equal(before, await f.AccountAsync());
        Assert.Equal(
            PasswordImportStatus.Imported,
            await f.Passwords.ImportAsync(
                f.Subject,
                Hasher.Hash("a different passphrase"),
                "lab:password-backfill",
                PasswordImportMode.Replace
            )
        );

        AuthenticationAccount after = await f.AccountAsync();
        Assert.Equal(before.CredentialVersion + 1, after.CredentialVersion);
        Assert.Equal(before.SecurityVersion + 1, after.SecurityVersion);
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync(password: "a different passphrase")).Status
        );
    }

    [Fact]
    public async Task ImportRejectsUnsupportedHashesAndUntrustedCallers()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();

        Assert.Equal(
            PasswordImportStatus.UnsupportedHash,
            await f.Passwords.ImportAsync(
                f.Subject,
                "c2FsdHNhbHRzYWx0:aGFzaGhhc2hoYXNo",
                "lab:password-backfill"
            )
        );
        Assert.Equal(
            PasswordImportStatus.UnsupportedHash,
            await f.Passwords.ImportAsync(
                f.Subject,
                PasswordCredentialTests.Hash(
                    "p",
                    Isopoh.Cryptography.Argon2.Argon2Type.HybridAddressing,
                    4096,
                    5
                ),
                "lab:password-backfill"
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ImportAsync(
                f.Subject,
                Hasher.Hash(PasswordFixture.Password),
                "not an actor key"
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ImportAsync(
                new("other-authority", TestUserIds.Of("user-1")),
                Hasher.Hash(PasswordFixture.Password),
                "lab:password-backfill"
            )
        );
        Assert.Null(await f.Store.ReadAsync(f.Subject, default));
    }

    [Fact]
    public async Task RehashLosesToAConcurrentSet()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        PasswordCredential read = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!;
        await f.Passwords.SetPasswordAsync(
            f.Subject,
            "a different passphrase",
            "test:admin"
        );

        PasswordWriteStatus rehash = await f.PasswordStore.WriteAsync(
            Write(f, PasswordWriteKind.Rehash) with
            {
                ExpectedPasswordVersion = read.Version,
                ExpectedHash = read.Hash,
            },
            default
        );

        Assert.Equal(PasswordWriteStatus.Conflict, rehash);
        Assert.Equal(
            PasswordWriteStatus.Conflict,
            await f.PasswordStore.WriteAsync(
                Write(f, PasswordWriteKind.Rehash) with
                {
                    ExpectedPasswordVersion = read.Version + 1,
                    ExpectedHash = read.Hash,
                },
                default
            )
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync(password: "a different passphrase")).Status
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            f.PasswordStore.WriteAsync(
                Write(f, PasswordWriteKind.Rehash),
                default
            )
        );
    }

    [Fact]
    public async Task WritingForANewSubjectCreatesItsAccountRow()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        Assert.Null(await f.Store.ReadAsync(f.Subject, default));

        await f.SeedAsync();

        Assert.Equal(1, (await f.AccountAsync()).CredentialVersion);
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.SubjectInitialized")
        );
        await using PasswordContext context = f.Factory.CreateDbContext();
        AuthenticationPasswordRecord row = await context
            .Set<AuthenticationPasswordRecord>()
            .SingleAsync();
        Assert.Equal(AuthenticationRules.SubjectKey(f.Subject), row.AccountKey);
        Assert.DoesNotContain(
            "argon2",
            row.ProtectedHash,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AHashCopiedToAnotherAccountDoesNotDecrypt()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));
        await f.SeedAsync(other);
        await using (PasswordContext context = f.Factory.CreateDbContext())
        {
            string source = AuthenticationRules.SubjectKey(f.Subject);
            string target = AuthenticationRules.SubjectKey(other);
            string copied = await context
                .Set<AuthenticationPasswordRecord>()
                .Where(row => row.AccountKey == source)
                .Select(row => row.ProtectedHash)
                .SingleAsync();
            await context
                .Set<AuthenticationPasswordRecord>()
                .Where(row => row.AccountKey == target)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ProtectedHash, copied)
                );
        }

        await Assert.ThrowsAnyAsync<Exception>(() =>
            f.PasswordStore.ReadAsync(other, default)
        );
    }

    [Fact]
    public async Task The024ModelHasNoPasswordTable()
    {
        await using var legacy =
            new StrongAuthenticationTests.AuthenticationFixture();
        await using StrongAuthenticationTests.AuthenticationContext context =
            legacy.Factory.CreateDbContext();

        Assert.Null(
            context.Model.FindEntityType(typeof(AuthenticationPasswordRecord))
        );
        Assert.DoesNotContain(
            context.Model.GetRelationalModel().Tables,
            table => table.Name == "authentication_passwords"
        );
    }

    [Fact]
    public Task SqliteDdlAddsOnlyThePasswordAndLimitTables() =>
        DdlAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresDdlAddsOnlyThePasswordAndLimitTables() =>
        DdlAsync(postgres: true);

    [Fact]
    public void SqlServerDdlCreatesThePasswordTable()
    {
        using var context = new SqlServerPasswordContext(
            new DbContextOptionsBuilder<SqlServerPasswordContext>()
                .UseSqlServer(
                    "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                )
                .Options
        );
        IModel model = context.GetService<IDesignTimeModel>().Model;
        string sql = string.Join(
            "\n",
            context
                .GetService<IMigrationsSqlGenerator>()
                .Generate(
                    context
                        .GetService<IMigrationsModelDiffer>()
                        .GetDifferences(null, model.GetRelationalModel()),
                    model
                )
                .Select(command => command.CommandText)
        );

        Assert.Contains(
            "CREATE TABLE [identity].[authentication_passwords]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[AccountKey] nvarchar(64) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ProtectedHash] nvarchar(2048) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "REFERENCES [identity].[authentication_accounts] ([Key]) ON DELETE CASCADE",
            sql,
            StringComparison.Ordinal
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentLoginsOnOneNameAdmitExactlyTheLimit()
    {
        await using var f = new PasswordFixture(
            postgres: true,
            configure: options =>
                options.LoginNameLimits = [new(TimeSpan.FromHours(1), 5)]
        );
        await f.InitializeAsync();

        PasswordLoginResult[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 16)
                .Select(i =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = f.NewScope();
                        return await scope
                            .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                            .VerifyLoginAsync(
                                new(
                                    "nobody@example.com",
                                    PasswordFixture.Password,
                                    PasswordFixture.NewClient()
                                )
                                {
                                    NetworkPartition = "203.0.113." + i,
                                }
                            );
                    })
                )
        );

        Assert.Equal(
            5,
            results.Count(value => value.Status == PasswordLoginStatus.Failed)
        );
        Assert.Equal(
            11,
            results.Count(value =>
                value.Status == PasswordLoginStatus.Throttled
            )
        );
        Assert.Equal(5, f.Hasher.Verifies);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentCorrectLoginsLeaveTheNameBudgetWhole()
    {
        await using var f = new PasswordFixture(
            postgres: true,
            configure: options =>
                options.LoginNameLimits = [new(TimeSpan.FromHours(1), 5)]
        );
        await f.InitializeAsync();
        await f.SeedAsync();

        // How many succeed depends on overlap: at most 5 are in flight at once.
        // Proofs for one account written at the same time can conflict after
        // the password verified; null records that outcome.
        PasswordLoginResult?[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 16)
                .Select(i =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = f.NewScope();
                        try
                        {
                            return await scope
                                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                                .VerifyLoginAsync(
                                    new(
                                        "alice@example.com",
                                        PasswordFixture.Password,
                                        PasswordFixture.NewClient()
                                    )
                                    {
                                        NetworkPartition = "203.0.113." + i,
                                    }
                                );
                        }
                        catch (StrongAuthenticationException error)
                            when (error.Code == "Authentication.Conflict")
                        {
                            return (PasswordLoginResult?)null;
                        }
                    })
                )
        );
        Assert.Contains(results, value =>
            value?.Status == PasswordLoginStatus.Succeeded
        );
        Assert.All(results, value =>
            Assert.True(
                value?.Status
                    is null
                        or PasswordLoginStatus.Succeeded
                        or PasswordLoginStatus.Throttled
            )
        );

        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(
                PasswordLoginStatus.Failed,
                (
                    await f.LoginAsync(
                        password: "wrong password value",
                        network: "198.51.100." + i
                    )
                ).Status
            );
        }
        Assert.Equal(
            PasswordLoginStatus.Throttled,
            (await f.LoginAsync(network: "192.0.2.9")).Status
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSetWinsOverConcurrentRehashAndImport()
    {
        await using var f = new PasswordFixture(postgres: true);
        await f.InitializeAsync();
        await f.SeedAsync();
        PasswordCredential read = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!;
        string set = Hasher.Hash("a different passphrase");
        AuthenticationSubject fresh = new("cloud", TestUserIds.Of("user-9"));
        string freshSet = Hasher.Hash("fresh set passphrase");

        PasswordWriteStatus[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 12)
                .Select(i =>
                    Task.Run(() =>
                        (i % 4) switch
                        {
                            0 => f.PasswordStore.WriteAsync(
                                Write(f, PasswordWriteKind.Rehash) with
                                {
                                    ExpectedPasswordVersion = read.Version,
                                    ExpectedHash = read.Hash,
                                },
                                default
                            ),
                            1 => f.PasswordStore.WriteAsync(
                                new(
                                    f.Subject,
                                    PasswordWriteKind.Set,
                                    set,
                                    f.Clock.GetUtcNow()
                                )
                                {
                                    ActorKey = "test:admin",
                                },
                                default
                            ),
                            2 => f.PasswordStore.WriteAsync(
                                new(
                                    fresh,
                                    PasswordWriteKind.Import,
                                    Hasher.Hash(PasswordFixture.Password),
                                    f.Clock.GetUtcNow()
                                )
                                {
                                    OnlyIfAbsent = true,
                                    ActorKey = "lab:password-backfill",
                                },
                                default
                            ),
                            _ => f.PasswordStore.WriteAsync(
                                new(
                                    fresh,
                                    PasswordWriteKind.Set,
                                    freshSet,
                                    f.Clock.GetUtcNow()
                                )
                                {
                                    ActorKey = "test:admin",
                                },
                                default
                            ),
                        }
                    )
                )
        );

        Assert.True(
            results.Count(value => value == PasswordWriteStatus.Written) >= 6
        );
        Assert.Equal(
            set,
            (await f.PasswordStore.ReadAsync(f.Subject, default))!.Hash
        );
        PasswordCredential last = (
            await f.PasswordStore.ReadAsync(fresh, default)
        )!;
        // Every Set ran; an import either ran before them or found a hash present.
        Assert.Equal(freshSet, last.Hash);
        Assert.Equal(3, (await f.AccountAsync(fresh)).CredentialVersion);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentImportsCreateOneAccountRow()
    {
        await using var f = new PasswordFixture(postgres: true);
        await f.InitializeAsync();
        string hash = Hasher.Hash(PasswordFixture.Password);

        PasswordImportStatus[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = f.NewScope();
                        return await scope
                            .ServiceProvider.GetRequiredService<IPasswordCredentialImporter>()
                            .ImportAsync(
                                f.Subject,
                                hash,
                                "lab:password-backfill"
                            );
                    })
                )
        );

        Assert.Equal(
            1,
            results.Count(value => value == PasswordImportStatus.Imported)
        );
        Assert.Equal(
            7,
            results.Count(value => value == PasswordImportStatus.Unchanged)
        );
        Assert.Equal(0, (await f.AccountAsync()).CredentialVersion);
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context.Set<AuthenticationAccountRecord>().CountAsync()
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAttemptLimiterRunsUnderARetryingExecutionStrategy()
    {
        await using var f = new PasswordFixture(postgres: true);
        await f.InitializeAsync();
        var limiter = new EfAuthenticationAttemptLimiter<PasswordContext>(
            f.Factory,
            new ActionLimiterOptions
            {
                PartitionKey =
                [
                    .. Enumerable.Range(1, 32).Select(i => (byte)i),
                ],
            }
        );
        ActionLimitKey key = new(
            "password.login.name",
            AuthenticationRules.Hash("ALICE"),
            TimeSpan.FromHours(1),
            2
        );

        Result first = await limiter.TryAcquireAsync(
            [key],
            f.Clock.GetUtcNow(),
            default
        );
        Result second = await limiter.TryAcquireAsync(
            [key],
            f.Clock.GetUtcNow(),
            default
        );
        Result third = await limiter.TryAcquireAsync(
            [key],
            f.Clock.GetUtcNow(),
            default
        );

        Assert.True(first.IsSuccess);
        Assert.True(second.IsSuccess);
        Assert.Equal(
            3600,
            Assert.IsType<RetryAfterError>(third.Error).RetryAfterSeconds
        );
    }

    private static async Task DdlAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await using PasswordContext after = f.Factory.CreateDbContext();
        var options =
            new DbContextOptionsBuilder<StrongAuthenticationTests.AuthenticationContext>();
        string connection = after.Database.GetConnectionString()!;
        if (postgres)
        {
            TestServer.UseConnection(options, connection);
        }
        else
        {
            options.UseSqlite(connection);
        }
        await using var before =
            new StrongAuthenticationTests.AuthenticationContext(
                options.Options
            );
        await before.Database.EnsureCreatedAsync();
        IModel model = after.GetService<IDesignTimeModel>().Model;
        IReadOnlyList<MigrationOperation> operations = after
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel(),
                model.GetRelationalModel()
            );

        // AddTasselliPasswordStore also registers the login continuation
        // store, whose table the password login flow uses. The context also
        // maps the access detail table, which the login access tests write,
        // and the remembered factor table the remembered login tests use.
        Assert.Equal(
            [
                "action_limits",
                "authentication_audit_access",
                "authentication_login_continuations",
                "authentication_passwords",
                "authentication_remembered_factors",
            ],
            operations
                .OfType<CreateTableOperation>()
                .Select(table => table.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.DoesNotContain(operations, operation =>
            operation
                is AddColumnOperation
                    or AlterColumnOperation
                    or DropColumnOperation
                    or DropTableOperation
        );

        // Apply the generated DDL to the 0.24 database, then use it.
        foreach (
            MigrationCommand command in after
                .GetService<IMigrationsSqlGenerator>()
                .Generate(operations, model)
        )
        {
            // SQL comes exclusively from this provider's EF migration generator.
            await after.Database.ExecuteSqlRawAsync(command.CommandText);
        }
        await f.SeedAsync();
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
    }

    private static PasswordWrite Write(
        PasswordFixture f,
        PasswordWriteKind kind
    ) =>
        new(
            f.Subject,
            kind,
            Hasher.Hash("reset passphrase"),
            f.Clock.GetUtcNow()
        )
        {
            ActorKey = "test:admin",
        };

    private static StrongAuthenticationService Service(PasswordFixture f) =>
        new(
            f.Store,
            f.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = "cloud",
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Primary,
                }
            ),
            f.Clock
        );

    private sealed class SqlServerPasswordContext(
        DbContextOptions<SqlServerPasswordContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration("identity")
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationPasswordConfiguration("identity")
            );
        }
    }
}
