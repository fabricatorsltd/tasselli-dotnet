using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;

namespace Fabricators.Integrations.Tests;

// The 0.26 schema: nullable columns on accounts and sessions, and the login
// continuation table. No server is needed for the DDL checks; they read what
// each provider's EF migration generator emits.
public sealed class LoginContinuationSchemaTests
{
    private static readonly string[] SessionColumns =
    [
        "ContextKey",
        "Persistent",
        "ActorAccountKey",
        "ActorSessionId",
        "ActorSecurityVersion",
        "ActorSessionVersion",
    ];

    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void GeneratedDdlHasTheStatedColumnsNullabilityAndIndexes(
        string provider
    )
    {
        using var context = new SchemaContext(Options(provider));
        string sql = Ddl(context);
        (string required, string optional, string text) = provider switch
        {
            "sqlite" => ("TEXT NOT NULL", "TEXT NULL", "TEXT NOT NULL"),
            "postgres" => (
                "character varying(64) NOT NULL",
                "character varying(64),",
                "character varying(16384) NOT NULL"
            ),
            _ => (
                "nvarchar(64) NOT NULL",
                "nvarchar(64) NULL",
                "nvarchar(max) NOT NULL"
            ),
        };
        string q = provider == "sqlserver" ? "[" : "\"";
        string c = provider == "sqlserver" ? "]" : "\"";

        Assert.Contains(q + "ProtectedPayload" + c + " " + text, sql);
        Assert.Contains(q + "TokenHash" + c + " " + required, sql);
        Assert.Contains(q + "BindingHash" + c + " " + required, sql);
        Assert.Contains(q + "ReserveRequestHash" + c + " " + optional, sql);
        Assert.Contains(q + "ReserveUtcTicks" + c + " ", sql);
        Assert.Contains(
            "IX_authentication_login_continuations_ExpiresUtcTicks",
            sql
        );
        Assert.Contains(
            "IX_interactive_sessions_ActorAccountKey_RevokedUtcTicks",
            sql
        );
        Assert.Contains(
            q
                + "Login"
                + c
                + " "
                + provider switch
                {
                    "sqlite" => "TEXT NULL",
                    "postgres" => "character varying(256),",
                    _ => "nvarchar(256) NULL",
                },
            sql
        );
        Assert.Contains("ON DELETE CASCADE", sql);
        Assert.DoesNotContain("WHERE", sql);
        Assert.DoesNotContain("CHECK", sql);
    }

    [Fact]
    public void ModelHasTheStatedKeysTokensNullabilityAndLengths()
    {
        using var context = new SchemaContext(Options("sqlite"));
        IModel model = context.GetService<IDesignTimeModel>().Model;
        IEntityType row = model.FindEntityType(
            typeof(LoginContinuationRecord)
        )!;

        Assert.Equal("authentication_login_continuations", row.GetTableName());
        Assert.Equal(
            ValueGenerated.Never,
            row.FindProperty("Id")!.ValueGenerated
        );
        Assert.True(row.FindProperty("Version")!.IsConcurrencyToken);
        Assert.Equal(
            16384,
            row.FindProperty("ProtectedPayload")!.GetMaxLength()
        );
        Assert.Equal(
            2048,
            row.FindProperty("ProtectedReceipt")!.GetMaxLength()
        );
        Assert.Equal(128, row.FindProperty("ChallengeId")!.GetMaxLength());
        string[] optional =
        [
            "ConsumedUtcTicks",
            "ChallengeId",
            "ReserveRequestHash",
            "ReserveUtcTicks",
            "ReceiptRequestHash",
            "ReceiptUntilUtcTicks",
            "ProtectedReceipt",
        ];
        Assert.All(optional, name =>
            Assert.True(row.FindProperty(name)!.IsNullable, name)
        );
        Assert.All(
            [
                "Id",
                "TokenHash",
                "AccountKey",
                "BindingHash",
                "Version",
                "CreatedUtcTicks",
                "ExpiresUtcTicks",
                "Attempts",
                "ProtectedPayload",
            ],
            name => Assert.False(row.FindProperty(name)!.IsNullable, name)
        );
        IEntityType session = model.FindEntityType(
            typeof(InteractiveSessionRecord)
        )!;
        Assert.Equal(128, session.FindProperty("ContextKey")!.GetMaxLength());
        Assert.Equal(
            64,
            session.FindProperty("ActorAccountKey")!.GetMaxLength()
        );
        Assert.All(SessionColumns, name =>
            Assert.True(session.FindProperty(name)!.IsNullable, name)
        );
        Assert.True(
            model
                .FindEntityType(typeof(AuthenticationAccountRecord))!
                .FindProperty("PasswordChangeRequiredUtcTicks")!
                .IsNullable
        );
    }

    [Fact]
    public async Task UpgradeFrom025AddsOnlyNullableColumnsIndexesAndTheTable()
    {
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        await using var current = new SchemaContext(
            new DbContextOptionsBuilder<SchemaContext>()
                .UseSqlite(connection)
                .Options
        );
        await using var legacy = new Version025Context(
            new DbContextOptionsBuilder<Version025Context>()
                .UseSqlite(connection)
                .Options
        );
        IReadOnlyList<MigrationOperation> operations = current
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                legacy
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel(),
                current
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel()
            );

        Assert.All(operations, operation =>
            Assert.True(
                operation
                    is AddColumnOperation { IsNullable: true }
                        or CreateIndexOperation
                        or CreateTableOperation,
                operation.ToString()
            )
        );
        Assert.Equal(
            [
                .. SessionColumns.Select(name =>
                    ("interactive_sessions", name)
                ),
                ("authentication_accounts", "PasswordChangeRequiredUtcTicks"),
                ("one_time_intents", "Login"),
            ],
            operations
                .OfType<AddColumnOperation>()
                .Select(value => (value.Table, value.Name))
                .OrderBy(value =>
                    value.Table switch
                    {
                        "interactive_sessions" => 0,
                        "authentication_accounts" => 1,
                        _ => 2,
                    }
                )
                .ThenBy(value => Array.IndexOf(SessionColumns, value.Name))
        );
        Assert.Equal(
            ["authentication_login_continuations"],
            operations
                .OfType<CreateTableOperation>()
                .Select(value => value.Name)
        );
    }

    [Fact]
    public async Task DeletingAnAccountCascadesItsContinuationsAndZeroTwentyFiveRowsRoundTrip()
    {
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        DbContextOptions<SchemaContext> options =
            new DbContextOptionsBuilder<SchemaContext>()
                .UseSqlite(connection)
                .Options;
        await using (var create = new SchemaContext(options))
        {
            await create.Database.EnsureCreatedAsync();
        }

        var sessionId = Guid.NewGuid();
        await using (var write = new SchemaContext(options))
        {
            write.Add(Account("kept"));
            write.Add(Account("gone"));
            write.Add(Session(sessionId, "kept"));
            write.Add(Continuation("gone"));
            write.Add(Continuation("gone"));
            write.Add(Continuation("kept"));
            write.Add(Intent());
            await write.SaveChangesAsync();
        }

        await using (var read = new SchemaContext(options))
        {
            InteractiveSessionRecord session =
                await read.Set<InteractiveSessionRecord>().SingleAsync();
            Assert.Null(session.ContextKey);
            Assert.Null(session.Persistent);
            Assert.Null(session.ActorAccountKey);
            Assert.Null(session.ActorSessionId);
            Assert.Null(session.ActorSecurityVersion);
            Assert.Null(session.ActorSessionVersion);
            Assert.Null(
                (
                    await read.Set<AuthenticationAccountRecord>().FirstAsync()
                ).PasswordChangeRequiredUtcTicks
            );
            Assert.Equal(
                3,
                await read.Set<LoginContinuationRecord>().CountAsync()
            );
            Assert.Null(
                (await read.Set<OneTimeIntentRecord>().SingleAsync()).Login
            );
        }

        await using (var delete = new SchemaContext(options))
        {
            delete.Remove(
                await delete
                    .Set<AuthenticationAccountRecord>()
                    .SingleAsync(row => row.Key == "gone")
            );
            await delete.SaveChangesAsync();
        }

        await using var after = new SchemaContext(options);
        Assert.Equal(
            ["kept"],
            await after
                .Set<LoginContinuationRecord>()
                .Select(row => row.AccountKey)
                .ToListAsync()
        );
    }

    private static AuthenticationAccountRecord Account(string key) =>
        new() { Key = key, ProtectedPayload = "payload" };

    // A row as 0.25 wrote it: none of the 0.26 columns set.
    private static InteractiveSessionRecord Session(Guid id, string account) =>
        new()
        {
            Id = id,
            AccountKey = account,
            ApplicationId = "app",
            ClientId = "client",
            BindingHash = "binding",
            ProtectedAuthentication = "payload",
        };

    // An intent as 0.25 wrote it: no Login.
    private static OneTimeIntentRecord Intent() =>
        new()
        {
            Id = Guid.NewGuid(),
            Purpose = "foundation.password-reset",
            Authority = "cloud",
            UserId = "user-1",
            TokenHash = new string('a', 64),
            CreatedUtcTicks = 1,
            ExpiresUtcTicks = 2,
        };

    private static LoginContinuationRecord Continuation(string account) =>
        new()
        {
            Id = Guid.NewGuid(),
            AccountKey = account,
            TokenHash = Guid.NewGuid().ToString("N"),
            BindingHash = "binding",
            ProtectedPayload = "payload",
        };

    private static string Ddl(DbContext context)
    {
        IModel model = context.GetService<IDesignTimeModel>().Model;
        return string.Join(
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
    }

    private static DbContextOptions<SchemaContext> Options(string provider)
    {
        var builder = new DbContextOptionsBuilder<SchemaContext>();
        return provider switch
        {
            "sqlite" => builder.UseSqlite("Data Source=:memory:").Options,
            "postgres" => builder
                .UseNpgsql("Host=postgres.invalid;Database=foundation")
                .Options,
            _ => builder
                .UseSqlServer(
                    "Server=sqlserver.invalid;Database=foundation;Encrypt=True"
                )
                .Options,
        };
    }

    private sealed class SchemaContext(DbContextOptions<SchemaContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new LoginContinuationConfiguration()
            );
            modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        }
    }

    // The 0.25 model: the current configurations minus everything added since.
    private sealed class Version025Context(
        DbContextOptions<Version025Context> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
            modelBuilder
                .Entity<AuthenticationAccountRecord>()
                .Ignore(value => value.PasswordChangeRequiredUtcTicks);
            modelBuilder
                .Entity<OneTimeIntentRecord>()
                .Ignore(value => value.Login);
            modelBuilder
                .Entity<InteractiveSessionRecord>()
                .Ignore(value => value.ContextKey)
                .Ignore(value => value.Persistent)
                .Ignore(value => value.ActorAccountKey)
                .Ignore(value => value.ActorSessionId)
                .Ignore(value => value.ActorSecurityVersion)
                .Ignore(value => value.ActorSessionVersion);
        }
    }
}
