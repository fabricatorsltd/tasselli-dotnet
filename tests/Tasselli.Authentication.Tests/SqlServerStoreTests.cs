using System.Data;
using System.Data.Common;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// No SQL Server is started: these tests check the generated DDL and the SQL
// each store operation sends, with connection opening and execution suppressed.
public sealed class SqlServerStoreTests
{
    [Fact]
    public void SqlServerMigrationCreatesTheTemplateIntentAndLimitTables()
    {
        using var context = new SqlServerContext(Options());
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
            "CREATE TABLE [mail].[mail_templates]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[TextSource] nvarchar(max) NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[HtmlSource] nvarchar(max) NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Locale] nvarchar(35) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "PRIMARY KEY ([AppId], [Key], [Locale])",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE TABLE [security].[one_time_intents]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE TABLE [security].[action_limits]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[KeyHash] nvarchar(64) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Events] nvarchar(max) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void SqlServerMigrationCreatesTheActionConfirmationTables()
    {
        using var context = new ActionContext(
            new DbContextOptionsBuilder<ActionContext>()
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

        foreach (
            string expected in new[]
            {
                "CREATE TABLE [security].[authentication_action_confirmations]",
                "[AccountKey] nvarchar(64) NOT NULL",
                "[ContextId] nvarchar(128) NOT NULL",
                "[TenantId] nvarchar(128) NOT NULL",
                "[Action] nvarchar(64) NOT NULL",
                "[RequestDigest] nvarchar(64) NOT NULL",
                "[PhraseDigest] nvarchar(64) NOT NULL",
                "[SecretDigest] nvarchar(64) NOT NULL",
                "[Method] nvarchar(32) NOT NULL",
                "[ConsumedUtcTicks] bigint NULL",
                "CONSTRAINT [PK_authentication_action_confirmations] PRIMARY KEY ([Id])",
                "CREATE INDEX [IX_authentication_action_confirmations_AccountKey_Action_CreatedUtcTicks] ON [security].[authentication_action_confirmations] ([AccountKey], [Action], [CreatedUtcTicks]);",
                "CREATE INDEX [IX_authentication_action_confirmations_ChallengeExpiresUtcTicks] ON [security].[authentication_action_confirmations] ([ChallengeExpiresUtcTicks]);",
                "CREATE TABLE [security].[authentication_audit_action]",
                "[TargetDigests] nvarchar(max) NULL",
                "[OperationDigest] nvarchar(64) NULL",
                "CONSTRAINT [PK_authentication_audit_action] PRIMARY KEY ([AuditId])",
            }
        )
        {
            Assert.Contains(expected, sql, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("WHERE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("FOREIGN KEY", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServerMigrationCreatesTheAccessAuditTables()
    {
        using var context = new AccessAuditContext(
            new DbContextOptionsBuilder<AccessAuditContext>()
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

        foreach (
            string expected in new[]
            {
                "CREATE TABLE [security].[authentication_audit_access]",
                "[Kind] nvarchar(32) NOT NULL",
                "[Point] nvarchar(32) NULL",
                "[Outcome] nvarchar(32) NULL",
                "[Reason] nvarchar(32) NULL",
                "[RuleId] nvarchar(128) NULL",
                "[ZoneId] nvarchar(256) NULL",
                "[TenantId] nvarchar(128) NULL",
                "[BlockId] nvarchar(64) NULL",
                "[Country] nvarchar(16) NULL",
                "[HourStartUtcTicks] bigint NULL",
                "[OverflowCount] bigint NULL",
                "[Change] nvarchar(max) NULL",
                "CONSTRAINT [PK_authentication_audit_access] PRIMARY KEY ([AuditId])",
                "CREATE TABLE [security].[authentication_audit_access_sources]",
                "[ProtectedPayload] nvarchar(max) NOT NULL",
                "[ExpiresUtcTicks] bigint NOT NULL",
                "CONSTRAINT [PK_authentication_audit_access_sources] PRIMARY KEY ([AuditId])",
                "CREATE INDEX [IX_authentication_audit_access_sources_ExpiresUtcTicks] ON [security].[authentication_audit_access_sources] ([ExpiresUtcTicks]);",
            }
        )
        {
            Assert.Contains(expected, sql, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("WHERE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("FOREIGN KEY", sql, StringComparison.Ordinal);
        // The key is the event's id, never generated; the payload width
        // above 4000 is nvarchar(max) here, so it is read from the model.
        IEntityType access = model.FindEntityType(
            typeof(AuthenticationAuditAccessRecord)
        )!;
        IEntityType sources = model.FindEntityType(
            typeof(AuthenticationAuditAccessSourceRecord)
        )!;
        Assert.Equal(
            ValueGenerated.Never,
            access
                .FindProperty(nameof(AuthenticationAuditAccessRecord.AuditId))!
                .ValueGenerated
        );
        Assert.Equal(
            ValueGenerated.Never,
            sources
                .FindProperty(
                    nameof(AuthenticationAuditAccessSourceRecord.AuditId)
                )!
                .ValueGenerated
        );
        IProperty payload = sources.FindProperty(
            nameof(AuthenticationAuditAccessSourceRecord.ProtectedPayload)
        )!;
        Assert.Equal(8192, payload.GetMaxLength());
        Assert.False(payload.IsNullable);
    }

    [Fact]
    public void SqlServerMigrationCreatesTheAccessPolicyTables()
    {
        using var context = new AccessPolicyContext(
            new DbContextOptionsBuilder<AccessPolicyContext>()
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

        foreach (
            string expected in new[]
            {
                "CREATE TABLE [security].[authentication_network_zones]",
                "[AuthorityHash] nvarchar(64) NOT NULL",
                "[TenantId] nvarchar(128) NOT NULL",
                "[Kind] nvarchar(16) NOT NULL",
                "[ZoneId] nvarchar(64) NOT NULL",
                "[DisplayName] nvarchar(80) NOT NULL",
                "[Networks] nvarchar(max) NOT NULL",
                "[Reason] nvarchar(200) NOT NULL",
                "[AuthorKey] nvarchar(64) NULL",
                "[ExpiresUtcTicks] bigint NULL",
                "[Permanent] bit NOT NULL",
                "[Version] bigint NOT NULL",
                "CONSTRAINT [PK_authentication_network_zones] PRIMARY KEY ([AuthorityHash], [TenantId], [Kind], [ZoneId])",
                "CREATE TABLE [security].[authentication_access_rules]",
                "[RuleId] nvarchar(64) NOT NULL",
                "[RuleJson] nvarchar(max) NOT NULL",
                "CONSTRAINT [PK_authentication_access_rules] PRIMARY KEY ([AuthorityHash], [TenantId], [RuleId])",
            }
        )
        {
            Assert.Contains(expected, sql, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("CREATE INDEX", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("WHERE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("FOREIGN KEY", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServerMigrationCreatesTheRememberedFactorTable()
    {
        using var context = new RememberedFactorContext(
            new DbContextOptionsBuilder<RememberedFactorContext>()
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

        foreach (
            string expected in new[]
            {
                "CREATE TABLE [security].[authentication_remembered_factors]",
                "[Id] uniqueidentifier NOT NULL",
                "[Authority] nvarchar(128) NOT NULL",
                "[UserId] uniqueidentifier NOT NULL",
                "[AccountKey] nvarchar(64) NOT NULL",
                "[SecretHash] nvarchar(64) NOT NULL",
                "[ZoneId] nvarchar(64) NULL",
                "[ZoneFingerprint] nvarchar(64) NULL",
                "[Method] int NOT NULL",
                "[FactorVerifiedUtcTicks] bigint NOT NULL",
                "[ExpiresUtcTicks] bigint NOT NULL",
                "[SecurityVersion] bigint NOT NULL",
                "[CredentialVersion] bigint NOT NULL",
                "[RevokedUtcTicks] bigint NULL",
                "[CreatedUtcTicks] bigint NOT NULL",
                "CONSTRAINT [PK_authentication_remembered_factors] PRIMARY KEY ([Id])",
                "CREATE UNIQUE INDEX [IX_authentication_remembered_factors_SecretHash] ON [security].[authentication_remembered_factors] ([SecretHash]);",
                "CREATE INDEX [IX_authentication_remembered_factors_AccountKey_ExpiresUtcTicks] ON [security].[authentication_remembered_factors] ([AccountKey], [ExpiresUtcTicks]);",
                "CREATE INDEX [IX_authentication_remembered_factors_ExpiresUtcTicks] ON [security].[authentication_remembered_factors] ([ExpiresUtcTicks]);",
                "CREATE INDEX [IX_authentication_remembered_factors_RevokedUtcTicks] ON [security].[authentication_remembered_factors] ([RevokedUtcTicks]);",
            }
        )
        {
            Assert.Contains(expected, sql, StringComparison.Ordinal);
        }
        // A unique index on a column that is never null gets no filter, and
        // the table references no other.
        Assert.DoesNotContain("WHERE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("FOREIGN KEY", sql, StringComparison.Ordinal);
        Assert.Equal(
            ValueGenerated.Never,
            model
                .FindEntityType(typeof(RememberedFactorRecord))!
                .FindProperty(nameof(RememberedFactorRecord.Id))!
                .ValueGenerated
        );
    }

    [Fact]
    public void SqlServerMigrationCreatesTheProviderGrantTable()
    {
        using var context = new ProviderGrantContext(
            new DbContextOptionsBuilder<ProviderGrantContext>()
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

        foreach (
            string expected in new[]
            {
                "CREATE TABLE [security].[provider_grants]",
                "[Id] uniqueidentifier NOT NULL",
                "[Authority] nvarchar(128) NOT NULL",
                "[AccountHash] nvarchar(64) NOT NULL",
                "[ProviderId] nvarchar(128) NOT NULL",
                "[OAuthClientId] nvarchar(256) NOT NULL",
                "[TokenType] int NOT NULL",
                "[Purpose] int NOT NULL",
                "[SubjectKey] nvarchar(64) NULL",
                "[State] int NOT NULL",
                "[Attempts] int NOT NULL",
                "[Version] bigint NOT NULL",
                "[ReceivedUtcTicks] bigint NOT NULL",
                "[NextAttemptUtcTicks] bigint NOT NULL",
                "[ProtectedPayload] nvarchar(max) NOT NULL",
                "CONSTRAINT [PK_provider_grants] PRIMARY KEY ([Id])",
                "CREATE UNIQUE INDEX [IX_provider_grants_Authority_AccountHash_OAuthClientId] ON [security].[provider_grants] ([Authority], [AccountHash], [OAuthClientId]);",
                "CREATE INDEX [IX_provider_grants_SubjectKey] ON [security].[provider_grants] ([SubjectKey]);",
                "CREATE INDEX [IX_provider_grants_State_NextAttemptUtcTicks] ON [security].[provider_grants] ([State], [NextAttemptUtcTicks]);",
            }
        )
        {
            Assert.Contains(expected, sql, StringComparison.Ordinal);
        }
        // The unique key is 896 bytes, under the 1,700 of an index, with no
        // filter, and the table references no other.
        Assert.DoesNotContain("WHERE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("FOREIGN KEY", sql, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SqlServerStoreOperationsUsePlainParameters()
    {
        var recorder = new SuppressedCommands();
        var factory = new SqlServerFactory(Options(recorder));
        var store = new EfMailTemplateStore<SqlServerContext>(factory);
        var now = new DateTimeOffset(2026, 11, 19, 9, 0, 0, TimeSpan.Zero);

        Assert.Empty(
            await store.ReadAsync(
                "qa",
                "welcome",
                ["it-CH", "it", "en"],
                default
            )
        );
        Assert.NotNull(
            await store.SaveAsync(
                "qa",
                "welcome",
                "it",
                new("Ciao", "Testo"),
                new string('a', 64),
                now,
                default
            )
        );
        Assert.True(await store.DeleteAsync("qa", "welcome", "it", default));

        Assert.Equal(3, recorder.Commands.Count);
        string read = recorder.Commands[0];
        Assert.Contains(
            "FROM [mail].[mail_templates]",
            read,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "OPENJSON",
            read,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain("json", read, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(5, recorder.Parameters[0]);
        Assert.StartsWith(
            "UPDATE",
            recorder.Commands[1],
            StringComparison.Ordinal
        );
        Assert.StartsWith(
            "DELETE",
            recorder.Commands[2],
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task SqlServerIntentRevocationIsOneDeleteWithPlainParameters()
    {
        var recorder = new SuppressedCommands();
        var store = new EfOneTimeIntentStore<SqlServerContext>(
            new SqlServerFactory(Options(recorder))
        );

        await store.RevokeForSubjectAsync(
            new("cloud", TestUserIds.Of("user-1")),
            "foundation.password-reset",
            default
        );
        await store.RevokeForSubjectAsync(
            new("cloud", TestUserIds.Of("user-1")),
            null,
            default
        );
        await store.TryRevokeAsync(Guid.NewGuid(), default);

        Assert.Equal(3, recorder.Commands.Count);
        Assert.All(recorder.Commands, command =>
        {
            Assert.StartsWith("DELETE", command, StringComparison.Ordinal);
            Assert.Contains(
                "[security].[one_time_intents]",
                command,
                StringComparison.Ordinal
            );
            Assert.Contains(
                "[ConsumedUtcTicks] IS NULL",
                command,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                "json",
                command,
                StringComparison.OrdinalIgnoreCase
            );
        });
        Assert.Equal([4, 2, 1], recorder.Parameters);
    }

    [Fact]
    public async Task SqlServerSyncReadsTheAppAndInsertsWithPlainParameters()
    {
        var recorder = new SuppressedCommands();
        var store = new EfMailTemplateStore<SqlServerContext>(
            new SqlServerFactory(Options(recorder))
        );
        var packaged = PackagedMailTemplates.FromAssembly(
            new ResourceAssembly(
                "Lab.MailTemplates.en.json",
                """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"welcome","subject":"S","text":"T"}]}"""
            ),
            "Lab.MailTemplates."
        );

        Assert.Equal(
            new MailTemplateSyncResult(1, 0, 0, 0),
            await store.SyncAsync(
                packaged,
                MailTemplateSyncMode.ReplaceChanged,
                new DateTimeOffset(2026, 11, 19, 9, 0, 0, TimeSpan.Zero),
                default
            )
        );

        Assert.Equal(2, recorder.Commands.Count);
        Assert.Contains(
            "FROM [mail].[mail_templates]",
            recorder.Commands[0],
            StringComparison.Ordinal
        );
        Assert.Equal(2, recorder.Parameters[0]);
        Assert.Contains(
            "INSERT INTO [mail].[mail_templates]",
            recorder.Commands[1],
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "json",
            string.Join("\n", recorder.Commands),
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public async Task SqlServerSessionListIsOneQueryWithPlainParameters()
    {
        var recorder = new SuppressedCommands();
        var store = new EfStrongAuthenticationStore<SessionContext>(
            new SessionFactory(
                new DbContextOptionsBuilder<SessionContext>()
                    .UseSqlServer(
                        "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                    )
                    .AddInterceptors(recorder)
                    .Options
            ),
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        var now = new DateTimeOffset(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);
        var initiator = new SessionState(
            Guid.NewGuid(),
            "test-product",
            SessionProfile.Browser,
            "browser",
            new string('a', 64),
            new(
                new("cloud", TestUserIds.Of("user-1")),
                StrongAuthenticationMethods.Primary,
                AuthenticationAssurance.Primary,
                now,
                0,
                0
            ),
            now,
            now.AddDays(30),
            now.AddDays(14),
            null
        );

        Assert.Empty(
            await store.ListSessionsAsync(initiator, now, 100, default)
        );

        string sql = Assert.Single(recorder.Commands);
        Assert.Contains(
            "FROM [security].[interactive_sessions]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains("MAX(", sql, StringComparison.Ordinal);
        Assert.Contains("ORDER BY CASE", sql, StringComparison.Ordinal);
        Assert.Contains("[SecurityVersion]", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("json", sql, StringComparison.OrdinalIgnoreCase);
    }

    private static DbContextOptions<SqlServerContext> Options(
        params IInterceptor[] interceptors
    ) =>
        new DbContextOptionsBuilder<SqlServerContext>()
            .UseSqlServer(
                "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
            )
            .AddInterceptors(interceptors)
            .Options;

    private sealed class ResourceAssembly(string name, string content)
        : System.Reflection.Assembly
    {
        public override string[] GetManifestResourceNames() => [name];

        public override Stream? GetManifestResourceStream(string resource) =>
            resource == name
                ? new MemoryStream(System.Text.Encoding.UTF8.GetBytes(content))
                : null;
    }

    private sealed class SqlServerContext(
        DbContextOptions<SqlServerContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new MailTemplateConfiguration("mail")
            );
            modelBuilder.ApplyConfiguration(
                new OneTimeIntentConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new ActionLimitConfiguration("security")
            );
        }
    }

    private sealed class ActionContext(DbContextOptions<ActionContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new ActionConfirmationConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditActionConfiguration("security")
            );
        }
    }

    private sealed class AccessPolicyContext(
        DbContextOptions<AccessPolicyContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new NetworkZoneConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new AccessRuleConfiguration("security")
            );
        }
    }

    private sealed class RememberedFactorContext(
        DbContextOptions<RememberedFactorContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration("security")
            );
    }

    private sealed class ProviderGrantContext(
        DbContextOptions<ProviderGrantContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new ProviderGrantConfiguration("security")
            );
    }

    private sealed class AccessAuditContext(
        DbContextOptions<AccessAuditContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessSourceConfiguration("security")
            );
        }
    }

    private sealed class SqlServerFactory(
        DbContextOptions<SqlServerContext> options
    ) : IDbContextFactory<SqlServerContext>
    {
        public SqlServerContext CreateDbContext() => new(options);
    }

    private sealed class SessionContext(
        DbContextOptions<SessionContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration("security")
            );
        }
    }

    private sealed class SessionFactory(
        DbContextOptions<SessionContext> options
    ) : IDbContextFactory<SessionContext>
    {
        public SessionContext CreateDbContext() => new(options);
    }

    private sealed class SuppressedCommands
        : DbCommandInterceptor,
            IDbConnectionInterceptor
    {
        public List<string> Commands { get; } = [];
        public List<int> Parameters { get; } = [];

        public ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => ValueTask.FromResult(InterceptionResult.Suppress());

        public InterceptionResult ConnectionOpening(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result
        ) => InterceptionResult.Suppress();

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Record(command);
            using var table = new DataTable();
            return ValueTask.FromResult(
                InterceptionResult<DbDataReader>.SuppressWithResult(
                    table.CreateDataReader()
                )
            );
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
            Record(command);
            return ValueTask.FromResult(
                InterceptionResult<int>.SuppressWithResult(1)
            );
        }

        private void Record(DbCommand command)
        {
            Commands.Add(command.CommandText);
            Parameters.Add(command.Parameters.Count);
        }
    }
}
