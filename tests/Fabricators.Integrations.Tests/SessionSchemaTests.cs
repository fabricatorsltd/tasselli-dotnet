using System.Text.Json;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;

namespace Fabricators.Integrations.Tests;

public sealed class SessionSchemaTests
{
    [Fact]
    public Task SqlitePopulatedUpgradeAndDdlRollbackAreGeneratedByEf() =>
        UpgradeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPopulatedUpgradeAndDdlRollbackAreGeneratedByEf() =>
        UpgradeAsync(postgres: true);

    private static async Task UpgradeAsync(bool postgres)
    {
        await using var fixture = new SessionFixture(postgres);
        await using StrongAuthenticationTests.AuthenticationContext current =
            fixture.Base.Factory.CreateDbContext();
        string connection = current.Database.GetConnectionString()!;
        var options = new DbContextOptionsBuilder<LegacyContext>();
        if (postgres)
        {
            options.UseNpgsql(connection);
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
        Assert.Contains(
            operations,
            operation =>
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
