using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class SessionSchemaTests
{
    private static readonly (string Table, string Column)[] AddedSince0214 =
    [
        ("authentication_audit", "ActorKey"),
        ("authentication_accounts", "HasTotp"),
        ("authentication_accounts", "PasskeyCount"),
        ("authentication_accounts", "HasRecovery"),
        ("authentication_accounts", "CredentialVersion"),
        ("authentication_accounts", "DeviceKeyCount"),
    ];

    [Fact]
    [Trait("Platform", "true")]
    public Task SqliteUpgradeFrom070KeepsLiveSessionsAndRollsBackMetadataDdl() =>
        UpgradeFrom070Async(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresUpgradeFrom070KeepsLiveSessionsAndRollsBackMetadataDdl() =>
        UpgradeFrom070Async(true);

    [Fact]
    public Task SqlitePopulatedUpgradeAndDdlRollbackAreGeneratedByEf() =>
        UpgradeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPopulatedUpgradeAndDdlRollbackAreGeneratedByEf() =>
        UpgradeAsync(postgres: true);

    [Fact]
    public Task SqliteUpgradeFrom0214AddsOnlyNullableIdentityColumns() =>
        UpgradeFrom0214Async(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresUpgradeFrom0214AddsOnlyNullableIdentityColumns() =>
        UpgradeFrom0214Async(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresClearFactorSummariesWalksKeysInBatches()
    {
        await using var f = new StrongAuthenticationTests.AuthenticationFixture(
            postgres: true
        );
        await f.InitializeAsync();
        foreach (string user in new[] { "user-1", "user-2", "user-3" })
        {
            Assert.True(
                await f.Store.TryCommitAsync(
                    new(
                        AuthenticationRules.Empty(
                            new("cloud", TestUserIds.Of(user))
                        ),
                        -1,
                        null,
                        f.Clock.GetUtcNow(),
                        1,
                        "Authentication.SubjectInitialized"
                    ),
                    default
                )
            );
        }
        Assert.Equal(
            0,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        var other =
            new EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext>(
                f.Factory,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
        Assert.Equal(
            new FactorKeyRingProbe(3, 3),
            await other.ProbeKeyRingAsync(10, default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            other.ClearFactorSummariesAsync(null, 2, default)
        );
        Assert.Equal(
            new FactorKeyRingProbe(3, 0),
            await f.Store.ProbeKeyRingAsync(10, default)
        );
        string? first = await f.Store.ClearFactorSummariesAsync(
            null,
            2,
            default
        );
        Assert.NotNull(first);
        Assert.Equal(
            2,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        string? second = await f.Store.ClearFactorSummariesAsync(
            first,
            2,
            default
        );
        Assert.NotNull(second);
        Assert.Null(
            await f.Store.ClearFactorSummariesAsync(second, 2, default)
        );
        Assert.Equal(
            3,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
        Assert.Equal(
            3,
            await f.Store.BackfillFactorSummariesAsync(100, default)
        );
        Assert.Equal(
            0,
            await f.Store.CountPendingFactorSummariesAsync(default)
        );
    }

    private static async Task UpgradeFrom0214Async(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await using StrongAuthenticationTests.AuthenticationContext current =
            f.Base.Factory.CreateDbContext();
        string connection = current.Database.GetConnectionString()!;
        var options = new DbContextOptionsBuilder<Version0214Context>();
        if (postgres)
        {
            TestServer.UseConnection(options, connection);
        }
        else
        {
            options.UseSqlite(connection);
        }
        var factory = new Version0214Factory(options.Options);
        await using Version0214Context legacy =
            await factory.CreateDbContextAsync();
        await legacy.Database.EnsureCreatedAsync();
        var oldStore = new EfStrongAuthenticationStore<Version0214Context>(
            factory,
            f.Base.StateProtector
        );
        var oldSessions = new InteractiveSessionService(
            oldStore,
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        var oldPrimary = new StrongAuthenticationService(
            oldStore,
            f.Base.Authority,
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = f.Base.Subject.Authority,
                    Issuer = "Test product",
                    Methods =
                        StrongAuthenticationMethods.Primary
                        | StrongAuthenticationMethods.Totp,
                }
            ),
            f.Base.Clock
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof =
            await oldPrimary.CompletePrimaryLoginAsync();
        SessionGrant grant = await oldSessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
        IModel before = legacy.GetService<IDesignTimeModel>().Model;
        IModel after = current.GetService<IDesignTimeModel>().Model;
        IReadOnlyList<MigrationOperation> operations = current
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before.GetRelationalModel(),
                after.GetRelationalModel()
            );
        Assert.All(operations, operation =>
            Assert.True(
                operation is AddColumnOperation { IsNullable: true },
                operation.ToString()
            )
        );
        Assert.Equal(
            AddedSince0214.Order().ToArray(),
            operations
                .Cast<AddColumnOperation>()
                .Select(value => (value.Table, value.Name))
                .Order()
                .ToArray()
        );
        IReadOnlyList<MigrationCommand> commands = current
            .GetService<IMigrationsSqlGenerator>()
            .Generate(operations, after);
        await ApplyAsync(f.Base.Factory, commands, commit: false);
        await oldSessions.AuthenticateAsync(grant.AccessToken, f.Client(grant));
        await ApplyAsync(f.Base.Factory, commands, commit: true);
        SessionIdentity upgraded = await f.Sessions.AuthenticateAsync(
            grant.AccessToken,
            f.Client(grant)
        );
        Assert.Equal(grant.Session.Id, upgraded.Session.Id);
        Assert.Null(upgraded.Session.Restriction);
        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );
        Assert.Equal(grant.Session.Id, refreshed.Session.Id);
        await using StrongAuthenticationTests.AuthenticationContext read =
            f.Base.Factory.CreateDbContext();
        Assert.All(
            await read.Set<AuthenticationAuditRecord>().ToArrayAsync(),
            row => Assert.Null(row.ActorKey)
        );
        Assert.Null(
            (
                await read.Set<AuthenticationAccountRecord>()
                    .AsNoTracking()
                    .SingleAsync()
            ).HasTotp
        );
        Assert.Equal(
            new AuthenticationFactorSummary(
                TestUserIds.Of("user-1"),
                false,
                0,
                false,
                0
            ),
            Assert.Single(
                await f.Base.Store.ReadFactorSummariesAsync(
                    "cloud",
                    [TestUserIds.Of("user-1")],
                    default
                )
            )
        );
        Assert.Equal(
            1,
            await f.Base.Store.CountPendingFactorSummariesAsync(default)
        );
        Assert.Equal(
            1,
            await f.Base.Store.BackfillFactorSummariesAsync(100, default)
        );
        Assert.Equal(
            0,
            await f.Base.Store.CountPendingFactorSummariesAsync(default)
        );
        Assert.False(
            (
                await read.Set<AuthenticationAccountRecord>()
                    .AsNoTracking()
                    .SingleAsync()
            ).HasTotp
        );
    }

    private static async Task UpgradeFrom070Async(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await using StrongAuthenticationTests.AuthenticationContext current =
            f.Base.Factory.CreateDbContext();
        string connection = current.Database.GetConnectionString()!;
        var options = new DbContextOptionsBuilder<Version070Context>();
        if (postgres)
        {
            TestServer.UseConnection(options, connection);
        }
        else
        {
            options.UseSqlite(connection);
        }
        var factory = new Version070Factory(options.Options);
        await using Version070Context legacy =
            await factory.CreateDbContextAsync();
        await legacy.Database.EnsureCreatedAsync();
        var oldStore = new EfStrongAuthenticationStore<Version070Context>(
            factory,
            f.Base.StateProtector
        );
        var oldSessions = new InteractiveSessionService(
            oldStore,
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        SessionGrant grant = await oldSessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
        AuthenticationAccount account = (
            await oldStore.ReadAsync(f.Base.Subject, default)
        )!;
        System.Text.Json.Nodes.JsonObject payload = JsonSerializer
            .SerializeToNode(account)!
            .AsObject();
        payload.Remove("CredentialVersion");
        AuthenticationAccountRecord row = await legacy
            .Set<AuthenticationAccountRecord>()
            .SingleAsync();
        row.ProtectedPayload = f.Base.StateProtector.Protect(
            "account:" + row.Key,
            payload.ToJsonString()
        );
        await legacy.SaveChangesAsync();
        IModel before = legacy.GetService<IDesignTimeModel>().Model;
        IModel after = current.GetService<IDesignTimeModel>().Model;
        IReadOnlyList<MigrationOperation> operations = current
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before.GetRelationalModel(),
                after.GetRelationalModel()
            );
        AddColumnOperation added = Assert.IsType<AddColumnOperation>(
            Assert.Single(operations)
        );
        Assert.Equal("ProtectedLoginInformation", added.Name);
        Assert.True(added.IsNullable);
        IReadOnlyList<MigrationCommand> commands = current
            .GetService<IMigrationsSqlGenerator>()
            .Generate(operations, after);
        await ApplyAsync(f.Base.Factory, commands, commit: false);
        await oldSessions.AuthenticateAsync(grant.AccessToken, f.Client(grant));
        await ApplyAsync(f.Base.Factory, commands, commit: true);
        SessionIdentity upgraded = await f.Sessions.AuthenticateAsync(
            grant.AccessToken,
            f.Client(grant)
        );
        Assert.Null(upgraded.Session.LoginInformation);
        Assert.Equal(
            0,
            (
                await f.Base.Store.ReadAsync(f.Base.Subject, default)
            )!.CredentialVersion
        );
        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );
        Assert.Equal(grant.Session.Id, refreshed.Session.Id);
        Assert.Equal(
            grant.Session.Authentication,
            refreshed.Session.Authentication
        );
    }

    private static async Task UpgradeAsync(bool postgres)
    {
        await using var fixture = new SessionFixture(postgres);
        await using StrongAuthenticationTests.AuthenticationContext current =
            fixture.Base.Factory.CreateDbContext();
        string connection = current.Database.GetConnectionString()!;
        var options = new DbContextOptionsBuilder<LegacyContext>();
        if (postgres)
        {
            TestServer.UseConnection(options, connection);
        }
        else
        {
            options.UseSqlite(connection);
        }
        await using var legacy = new LegacyContext(options.Options);
        await legacy.Database.EnsureCreatedAsync();
        string key = AuthenticationRules.SubjectKey(fixture.Base.Subject);
        string json = JsonSerializer.Serialize(
            new
            {
                fixture.Base.Subject,
                Version = 0L,
                SecurityVersion = 0L,
                Passkeys = Array.Empty<PasskeyCredential>(),
                Totp = (TotpCredential?)null,
                RecoveryHashes = Array.Empty<string>(),
                Completions = Array.Empty<AuthenticationCompletion>(),
            }
        );
        legacy.Add(
            new AuthenticationAccountRecord
            {
                Key = key,
                Version = 0,
                SecurityVersion = 0,
                ProtectedPayload = fixture.Base.StateProtector.Protect(
                    "account:" + key,
                    json
                ),
            }
        );
        await legacy.SaveChangesAsync();
        IModel before = legacy.GetService<IDesignTimeModel>().Model;
        IModel after = current.GetService<IDesignTimeModel>().Model;
        IReadOnlyList<MigrationOperation> operations = current
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before.GetRelationalModel(),
                after.GetRelationalModel()
            );
        Assert.Contains(operations, operation =>
            operation
                is AddColumnOperation
                {
                    Name: "SessionVersion",
                    DefaultValue: 0L
                }
        );
        Assert.Equal(2, operations.OfType<CreateTableOperation>().Count());
        IReadOnlyList<MigrationCommand> commands = current
            .GetService<IMigrationsSqlGenerator>()
            .Generate(operations, after);
        await ApplyAsync(fixture.Base.Factory, commands, commit: false);
        string payload = (
            await legacy
                .Set<AuthenticationAccountRecord>()
                .AsNoTracking()
                .SingleAsync()
        ).ProtectedPayload;
        Assert.Equal(
            json,
            fixture.Base.StateProtector.Unprotect("account:" + key, payload)
        );
        await ApplyAsync(fixture.Base.Factory, commands, commit: true);
        AuthenticationAccount upgraded = (
            await fixture.Base.Store.ReadAsync(fixture.Base.Subject, default)
        )!;
        Assert.Equal(0, upgraded.SessionVersion);
        Assert.Equal(fixture.Base.Subject, upgraded.Subject);
        SessionGrant grant = await fixture.LoginAsync();
        await fixture.Sessions.AuthenticateAsync(
            grant.AccessToken,
            fixture.Client(grant)
        );
    }

    private static async Task ApplyAsync(
        StrongAuthenticationTests.AuthenticationFactory factory,
        IReadOnlyList<MigrationCommand> commands,
        bool commit
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext strategy =
            factory.CreateDbContext();
        await strategy
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using StrongAuthenticationTests.AuthenticationContext context =
                    factory.CreateDbContext();
                await using Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync();
                foreach (MigrationCommand command in commands)
                {
                    // SQL comes exclusively from this provider's EF migration generator.
                    await context.Database.ExecuteSqlRawAsync(
                        command.CommandText
                    );
                }
                if (commit)
                {
                    await transaction.CommitAsync();
                }
                else
                {
                    await transaction.RollbackAsync();
                }
            });
    }

    private sealed class Version0214Factory(
        DbContextOptions<Version0214Context> options
    ) : IDbContextFactory<Version0214Context>
    {
        public Version0214Context CreateDbContext() => new(options);

        public Task<Version0214Context> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => Task.FromResult(CreateDbContext());
    }

    // The 0.21.4 model: current configurations minus every column added since.
    private sealed class Version0214Context(
        DbContextOptions<Version0214Context> options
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
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration()
            );
            modelBuilder
                .Entity<AuthenticationAuditRecord>()
                .Ignore(value => value.ActorKey);
            modelBuilder
                .Entity<AuthenticationAccountRecord>()
                .Ignore(value => value.HasTotp)
                .Ignore(value => value.PasskeyCount)
                .Ignore(value => value.HasRecovery)
                .Ignore(value => value.CredentialVersion)
                .Ignore(value => value.DeviceKeyCount);
        }
    }

    private sealed class Version070Factory(
        DbContextOptions<Version070Context> options
    ) : IDbContextFactory<Version070Context>
    {
        public Version070Context CreateDbContext() => new(options);

        public Task<Version070Context> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => Task.FromResult(CreateDbContext());
    }

    private sealed class Version070Context(
        DbContextOptions<Version070Context> options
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
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration()
            );
            modelBuilder
                .Entity<InteractiveSessionRecord>()
                .Ignore(value => value.ProtectedLoginInformation);
        }
    }

    private sealed class LegacyContext(DbContextOptions<LegacyContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder
                .Entity<AuthenticationAccountRecord>()
                .Ignore(value => value.SessionVersion);
            modelBuilder.ApplyConfiguration(
                new AuthenticationCredentialConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationChallengeConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
        }
    }
}
