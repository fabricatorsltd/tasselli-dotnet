using System.Data;
using System.Data.Common;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Integrations.Tests;

// SQL Server runs in process with connection opening and execution
// suppressed; SQLite and PostgreSQL run the statements and record them.
public sealed partial class MailStoreShapeTests
{
    private static readonly ValueConverter<string?, byte> TransportCode = new(
        value =>
            value == MailTransportNames.Smtp ? (byte)0
            : value == MailTransportNames.Graph ? (byte)1
            : value == MailTransportNames.Gmail ? (byte)2
            : (byte)255,
        code =>
            code == 0 ? MailTransportNames.Smtp
            : code == 1 ? MailTransportNames.Graph
            : code == 2 ? MailTransportNames.Gmail
            : "other"
    );

    [Fact]
    public void SqlServerMigrationCreatesTheMailTablesWithoutFilteredIndexes()
    {
        using var context = new ShapeContext(SqlServer());
        string sql = CreateScript(context);
        foreach (
            string expected in new[]
            {
                "CREATE TABLE [mail].[mail_outbox]",
                "CREATE TABLE [mail].[mail_outbox_markers]",
                "CREATE TABLE [mail].[mail_delivery_log]",
                "CREATE TABLE [mail].[mail_previews]",
                "[Payload] varbinary(max) NULL",
                "[RenderedPayload] varbinary(max) NULL",
                "[Ciphertext] varbinary(max) NOT NULL",
                "[Context] nvarchar(2000) NULL",
                "[Transport] nvarchar(32) NULL",
                "[TextSource] nvarchar(max) NULL",
                "[LayoutKey] nvarchar(128) NULL",
            }
        )
        {
            Assert.Contains(expected, sql, StringComparison.Ordinal);
        }
        Assert.DoesNotContain(" WHERE ", sql, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SqlServerClaimAndSupersedeUseOneConditionalStatement()
    {
        var recorder = new Recorder(suppress: true);
        await using var context = new ShapeContext(SqlServer(recorder));
        await MailOutboxDispatcher<ShapeContext>.ClaimRowAsync(
            context.Set<MailOutboxRecord>(),
            Guid.NewGuid(),
            1,
            Guid.NewGuid(),
            2,
            default
        );
        await MailOutboxDispatcher<ShapeContext>.SupersedeLeasedAsync(
            context.Set<MailOutboxRecord>(),
            Guid.NewGuid(),
            Guid.NewGuid(),
            1,
            default
        );
        Assert.Equal(2, recorder.Commands.Count);
        string claim = recorder.Commands[0];
        Assert.StartsWith("UPDATE", claim, StringComparison.Ordinal);
        Assert.Contains(
            "[Attempts] = [m].[Attempts] + 1",
            claim,
            StringComparison.Ordinal
        );
        AssertTieBreak(recorder.Commands[1]);
        Assert.DoesNotContain(
            "json",
            string.Join("\n", recorder.Commands),
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public Task SqliteSupersedeComparesGuidsInTheDatabase() =>
        DatabaseTieBreakAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresSupersedeComparesGuidsInTheDatabase() =>
        DatabaseTieBreakAsync(true);

    [Fact]
    public async Task SqlServerMarkerReadsAndLogPurgeUsePlainParameters()
    {
        var recorder = new Recorder(suppress: true);
        await using var context = new ShapeContext(SqlServer(recorder));
        var writer = new EfMailOutboxWriter(
            Microsoft.Extensions.Options.Options.Create(
                new MailOutboxOptions { MessageIdDomain = "mail.test" }
            ),
            new Tasselli.Security.DataProtection.DataProtectionSecretProtector(
                MailOutboxFixture.Keys
            ),
            TimeProvider.System
        );
        await writer.ExistingMarkersAsync(
            [.. Enumerable.Range(0, 70).Select(index => "k" + index)],
            context
        );
        Assert.Equal(2, recorder.Commands.Count);
        // The last chunk of 6 keys is padded to 8, one query shape per size.
        Assert.Equal([64, 8], recorder.Parameters);
        Assert.DoesNotContain(
            "OPENJSON",
            string.Join("\n", recorder.Commands),
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public async Task SqlServerConvertedTicksAreFilteredAsDateTimeOffset()
    {
        var recorder = new Recorder(suppress: true);
        var factory = new Factory(() => new QaContext(SqlServer(recorder)));
        var log = new EfMailDeliveryLog<QaContext>(factory);
        await log.QueryAsync(
            new() { From = MailOutboxFixture.Start },
            (OffsetPaginationRequest)
                PaginationParser.Parse(new(Page: 1, PageSize: 10)).Value
        );
        string query = Assert.Single(recorder.Commands);
        Assert.Contains(
            "FROM [mail].[EmailRows]",
            query,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[e].[CreatedAt] >= @",
            query,
            StringComparison.Ordinal
        );
        Assert.Contains(DbType.DateTimeOffset, recorder.Types);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            log.QueryAsync(
                new() { CorrelationKey = "x" },
                (OffsetPaginationRequest)
                    PaginationParser.Parse(new(Page: 1, PageSize: 10)).Value
            )
        );

        await using var union = new QaContext(SqlServer());
        string sql = union
            .Set<MailOutboxRecord>()
            .Select(row => new StaffRow
            {
                Outbox = true,
                Id = row.Id,
                Ticks = row.CreatedUtcTicks,
            })
            .Concat(
                union
                    .Set<MailDeliveryLogRecord>()
                    .Select(row => new StaffRow
                    {
                        Outbox = false,
                        Id = row.Id,
                        Ticks = row.AttemptedUtcTicks,
                    })
            )
            .OrderByDescending(row => row.Ticks)
            .ThenByDescending(row => row.Id)
            .Take(20)
            .ToQueryString();
        Assert.Contains("UNION ALL", sql, StringComparison.Ordinal);
        Assert.Contains("[m].[CreatedAt]", sql, StringComparison.Ordinal);
        Assert.Contains("[e].[CreatedAt]", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void QaEmailRowsMapInPlaceAndOnlyAddTheMessageId()
    {
        using var before = new QaBeforeContext();
        using var after = new QaContext(SqlServer());
        IReadOnlyList<MigrationOperation> operations = Differences(
            before,
            after,
            "EmailRows"
        );
        AddColumnOperation added = Assert.IsType<AddColumnOperation>(
            Assert.Single(operations)
        );
        Assert.Equal("MessageId", added.Name);
        Assert.True(added.IsNullable);
        Assert.Equal(200, added.MaxLength);
    }

    // G-6: the account key column is the whole migration on every provider:
    // one nullable column and one unfiltered index, no table rebuild.
    [Theory]
    [InlineData("sqlserver")]
    [InlineData("postgres")]
    [InlineData("sqlite")]
    public void TheSubjectKeyAddsOneNullableColumnAndOneIndex(string provider)
    {
        using var before = new BeforeKeyContext(Provider(provider));
        using var after = new KeyContext(Provider(provider));

        IReadOnlyList<MigrationOperation> operations = Differences(
            before,
            after,
            "mail_outbox"
        );

        Assert.Equal(2, operations.Count);
        AddColumnOperation added = Assert.Single(
            operations.OfType<AddColumnOperation>()
        );
        Assert.Equal(nameof(MailOutboxRecord.SubjectKey), added.Name);
        Assert.True(added.IsNullable);
        Assert.Equal(64, added.MaxLength);
        CreateIndexOperation index = Assert.Single(
            operations.OfType<CreateIndexOperation>()
        );
        Assert.Equal([nameof(MailOutboxRecord.SubjectKey)], index.Columns);
        Assert.Null(index.Filter);
        Assert.False(index.IsUnique);
        string sql = string.Join(
            "\n",
            after
                .GetService<IMigrationsSqlGenerator>()
                .Generate(
                    operations,
                    after.GetService<IDesignTimeModel>().Model
                )
                .Select(command => command.CommandText)
        );
        Assert.Contains("ALTER TABLE", sql, StringComparison.Ordinal);
        Assert.Contains("CREATE INDEX", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("ef_temp", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("DROP TABLE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain(" WHERE ", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void QaMailDeliveryKeysMapInPlaceWithoutChanges()
    {
        using var before = new QaBeforeContext();
        using var after = new QaContext(SqlServer());
        Assert.Empty(Differences(before, after, "MailDeliveryKeys"));
    }

    [Fact]
    public async Task SqliteRejectsConvertedClaimColumns()
    {
        await using var fixture = new MailOutboxFixture(outbox: builder =>
            builder
                .Property(row => row.DueUtcTicks)
                .HasConversion(MailOutboxConfiguration.TicksAsDateTimeOffset)
        );
        await fixture.InitializeAsync();
        await using Microsoft.Extensions.DependencyInjection.ServiceProvider provider =
            fixture.Services(new());
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Microsoft
                .Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<
                    MailOutboxDispatcher<MailOutboxContext>
                >(provider)
                .DispatchOnceAsync()
        );
    }

    private static async Task DatabaseTieBreakAsync(bool postgres)
    {
        var recorder = new Recorder(suppress: false);
        await using var fixture = new MailOutboxFixture(
            postgres,
            interceptors: recorder
        );
        await fixture.InitializeAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        recorder.Commands.Clear();
        Assert.Equal(
            0,
            await MailOutboxDispatcher<MailOutboxContext>.SupersedeLeasedAsync(
                context.Set<MailOutboxRecord>(),
                Guid.NewGuid(),
                Guid.NewGuid(),
                1,
                default
            )
        );
        AssertTieBreak(Assert.Single(recorder.Commands));
    }

    // The newer row wins on (CreatedUtcTicks, Id) with the database's own
    // Guid comparison, never one computed in the client.
    private static void AssertTieBreak(string sql)
    {
        Assert.StartsWith("UPDATE", sql.TrimStart(), StringComparison.Ordinal);
        Assert.Contains("EXISTS", sql, StringComparison.Ordinal);
        Assert.Matches(TieBreak(), sql);
        Assert.Matches(NewerTicks(), sql);
    }

    private static IReadOnlyList<MigrationOperation> Differences(
        DbContext before,
        DbContext after,
        string table
    ) =>
        [
            .. after
                .GetService<IMigrationsModelDiffer>()
                .GetDifferences(
                    before
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel(),
                    after
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel()
                )
                .Where(operation =>
                    operation switch
                    {
                        TableOperation value => value.Name == table,
                        ColumnOperation value => value.Table == table,
                        CreateIndexOperation value => value.Table == table,
                        DropIndexOperation value => value.Table == table,
                        RenameIndexOperation value => value.Table == table,
                        DropTableOperation value => value.Name == table,
                        _ => true,
                    }
                ),
        ];

    private static string CreateScript(DbContext context)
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

    private static DbContextOptions Provider(string name) =>
        name switch
        {
            "sqlserver" => SqlServer(),
            "postgres" => new DbContextOptionsBuilder()
                .UseNpgsql("Host=postgres.invalid;Database=tasselli")
                .Options,
            _ => new DbContextOptionsBuilder()
                .UseSqlite("Data Source=:memory:")
                .Options,
        };

    private static DbContextOptions SqlServer(
        params IInterceptor[] interceptors
    ) =>
        new DbContextOptionsBuilder()
            .UseSqlServer(
                "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
            )
            .AddInterceptors(interceptors)
            .Options;

    [GeneratedRegex(@"\.\W?Id\W? > \W?\w+\W?\.\W?Id\W?")]
    private static partial Regex TieBreak();

    [GeneratedRegex(@"\.\W?CreatedUtcTicks\W? > \W?\w+\W?\.\W?CreatedUtcTicks")]
    private static partial Regex NewerTicks();

    private sealed class StaffRow
    {
        public bool Outbox { get; set; }
        public Guid Id { get; set; }
        public long Ticks { get; set; }
    }

    private sealed class ShapeContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new MailTemplateConfiguration("mail")
            );
            modelBuilder.ApplyConfiguration(
                new MailOutboxConfiguration("mail")
            );
            modelBuilder.ApplyConfiguration(
                new MailOutboxMarkerConfiguration("mail")
            );
            modelBuilder.ApplyConfiguration(
                new MailDeliveryLogConfiguration("mail")
            );
            modelBuilder.ApplyConfiguration(
                new MailPreviewConfiguration("mail")
            );
        }
    }

    // The outbox before and after the account key column.
    private sealed class BeforeKeyContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new MailOutboxConfiguration(customize: builder =>
                    builder.Ignore(row => row.SubjectKey)
                )
            );
    }

    private sealed class KeyContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
    }

    // Synthetic legacy schema for in-place mapping checks.
    private sealed class QaContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new MailOutboxConfiguration("mail", customize: builder =>
                    builder
                        .Property(row => row.CreatedUtcTicks)
                        .HasColumnName("CreatedAt")
                        .HasConversion(
                            MailOutboxConfiguration.TicksAsDateTimeOffset
                        )
                )
            );
            modelBuilder.ApplyConfiguration(
                new MailOutboxMarkerConfiguration(
                    "mail",
                    "MailDeliveryKeys",
                    builder =>
                    {
                        builder.Ignore(row => row.ItemId);
                        builder.Ignore(row => row.ExpiresUtcTicks);
                        builder
                            .Property(row => row.CreatedUtcTicks)
                            .HasColumnName("CreatedAt")
                            .HasConversion(
                                MailOutboxMarkerConfiguration.TicksAsDateTimeOffset
                            );
                    }
                )
            );
            modelBuilder.ApplyConfiguration(
                new MailDeliveryLogConfiguration(
                    "mail",
                    "EmailRows",
                    optionalIndexes: false,
                    customize: builder =>
                    {
                        builder
                            .Property(row => row.Recipient)
                            .HasColumnName("ToEmail");
                        builder
                            .Property(row => row.TemplateKey)
                            .HasMaxLength(50);
                        builder.Property(row => row.Locale).HasMaxLength(5);
                        builder
                            .Property(row => row.Status)
                            .HasConversion<byte>()
                            .HasColumnType("tinyint");
                        builder
                            .Property(row => row.AttemptedUtcTicks)
                            .HasColumnName("CreatedAt")
                            .HasConversion(
                                MailDeliveryLogConfiguration.TicksAsDateTimeOffset
                            );
                        builder
                            .HasIndex(row => row.AttemptedUtcTicks)
                            .HasDatabaseName("IX_EmailRows_CreatedAt");
                        builder
                            .Property(row => row.OutboxItemId)
                            .HasColumnName("OutboxMessageId");
                        builder
                            .HasIndex(row => row.OutboxItemId)
                            .HasDatabaseName("IX_EmailRows_OutboxMessageId")
                            .HasFilter("[OutboxMessageId] IS NOT NULL");
                        builder
                            .Property(row => row.Transport)
                            .HasConversion(TransportCode)
                            .HasColumnType("tinyint");
                        builder.Ignore(row => row.AppId);
                        builder.Ignore(row => row.Failure);
                        builder.Ignore(row => row.StatusCode);
                        builder.Ignore(row => row.ProviderErrorCode);
                        builder.Ignore(row => row.ConnectionId);
                        builder.Ignore(row => row.ProviderMessageId);
                        builder.Ignore(row => row.ProviderRequestId);
                        builder.Ignore(row => row.Attempt);
                        builder.Ignore(row => row.TemplateRevision);
                        builder.Ignore(row => row.LayoutRevision);
                        builder.Ignore(row => row.CorrelationKey);
                    }
                )
            );
        }
    }

    private sealed class QaBeforeContext() : DbContext(SqlServer())
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<EmailLog>(builder =>
            {
                builder.ToTable("EmailRows", "mail");
                builder.HasKey(row => row.Id);
                builder
                    .Property(row => row.ToEmail)
                    .IsRequired()
                    .HasMaxLength(320);
                builder
                    .Property(row => row.TemplateKey)
                    .IsRequired()
                    .HasMaxLength(50);
                builder
                    .Property(row => row.Locale)
                    .IsRequired()
                    .HasMaxLength(5);
                builder
                    .Property(row => row.Subject)
                    .IsRequired()
                    .HasMaxLength(200);
                builder.Property(row => row.Status).HasConversion<byte>();
                builder.Property(row => row.Error).HasMaxLength(1000);
                builder
                    .HasIndex(row => row.CreatedAt)
                    .HasDatabaseName("IX_EmailRows_CreatedAt");
                builder
                    .HasIndex(row => row.OutboxMessageId)
                    .HasDatabaseName("IX_EmailRows_OutboxMessageId")
                    .HasFilter("[OutboxMessageId] IS NOT NULL");
                builder.Property(row => row.Transport).HasConversion<byte>();
            });
            modelBuilder.Entity<EmailSendMarker>(builder =>
            {
                builder.ToTable("MailDeliveryKeys", "mail");
                builder.HasKey(row => row.Key);
                builder.Property(row => row.Key).HasMaxLength(100);
            });
        }
    }

    private sealed class EmailLog
    {
        public Guid Id { get; set; }
        public string ToEmail { get; set; } = "";
        public string TemplateKey { get; set; } = "";
        public string Locale { get; set; } = "";
        public string Subject { get; set; } = "";
        public EmailDeliveryStatus Status { get; set; }
        public string? Error { get; set; }
        public DateTimeOffset CreatedAt { get; set; }
        public Guid? OutboxMessageId { get; set; }
        public EmailTransport? Transport { get; set; }
    }

    private sealed class EmailSendMarker
    {
        public string Key { get; set; } = "";
        public DateTimeOffset CreatedAt { get; set; }
    }

    private enum EmailDeliveryStatus
    {
        Sent = 0,
        Failed = 1,
        UnknownOutcome = 2,
    }

    private enum EmailTransport
    {
        Smtp = 0,
        Graph = 1,
        Gmail = 2,
        Other = 255,
    }

    private sealed class Factory(Func<QaContext> create)
        : IDbContextFactory<QaContext>
    {
        public QaContext CreateDbContext() => create();
    }

    private sealed class Recorder(bool suppress)
        : DbCommandInterceptor,
            IDbConnectionInterceptor
    {
        public List<string> Commands { get; } = [];
        public List<int> Parameters { get; } = [];
        public List<DbType> Types { get; } = [];

        public ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) =>
            ValueTask.FromResult(
                suppress ? InterceptionResult.Suppress() : result
            );

        public InterceptionResult ConnectionOpening(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result
        ) => suppress ? InterceptionResult.Suppress() : result;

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
            if (!suppress)
            {
                return ValueTask.FromResult(result);
            }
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
                suppress
                    ? InterceptionResult<int>.SuppressWithResult(0)
                    : result
            );
        }

        private void Record(DbCommand command)
        {
            Commands.Add(command.CommandText);
            Parameters.Add(command.Parameters.Count);
            foreach (DbParameter parameter in command.Parameters)
            {
                Types.Add(parameter.DbType);
            }
        }
    }
}
