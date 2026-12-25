using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The filter of the change log by the code of an act, and its index.
public sealed class AuditReasonCodeTests
{
    private const string Index =
        "IX_audit_entries_ChainId_ReasonCode_RecordedUtcTicks_Id";
    private const string Refunded = "order.refunded";

    private static readonly string[] Columns =
    [
        nameof(AuditEntryRecord.ChainId),
        nameof(AuditEntryRecord.ReasonCode),
        nameof(AuditEntryRecord.RecordedUtcTicks),
        nameof(AuditEntryRecord.Id),
    ];

    [Fact]
    public Task TheFilterFindsTheWholeCodeInBothOrders() => FiltersAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheFilterFindsTheWholeCodeInBothOrders() =>
        FiltersAsync(true);

    [Fact]
    public Task TheIndexServesTheRecordedOrder() => PlansAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheIndexServesTheRecordedOrder() => PlansAsync(true);

    // Written by the version before the filter: a stored view or reveal and a
    // cursor in the hands of a client stay valid.
    [Fact]
    public void AQueryWithoutACodeKeepsItsHashAndItsCursor()
    {
        var plain = new AuditEntryQuery("default");
        var full = new AuditEntryQuery("s0.c-acme")
        {
            EntityType = "sales.invoice",
            EntityKey = "[\"1\"]",
            Action = AuditAction.Modified,
            FromUtc = AuditFixture.Start,
            ToUtc = AuditFixture.Start.AddDays(1),
            Order = AuditEntryOrder.Sequence,
            Limit = 7,
        };
        var id = new Guid("0199c0de-0000-7000-8000-000000000001");
        foreach (
            (
                AuditEntryQuery query,
                string hash,
                string cursor,
                string next
            ) in new[]
            {
                (
                    plain,
                    "1152ccac23f2e8a346dfe3dff8d09afd286b0f40e58bc132b3d17318371d918b",
                    "AQAAAAAAAAAAKgGZwN4AAHAAgAAAAAAAAAHjcjf2ZmqZowea13N03-ZF",
                    "864b31e67b3cfddb01fcb04d20b274a0c84c7e49f4cdf0fb6c4062af8cb2c0e3"
                ),
                (
                    full,
                    "d672d54785031239f3846fd15b44db62ff0a19bc43b6676c4da4ac66bf88a2ce",
                    "AQEAAAAAAAAAKgGZwN4AAHAAgAAAAAAAAAE_8TszWVOH-QK_6TvDhcfP",
                    "e0d61cd1120cbfbe7f7e8f0b73b0e65746d5b09d81ccbd2de80a28a2acc93415"
                ),
            }
        )
        {
            Assert.Equal(hash, query.Hash());
            Assert.Equal(cursor, AuditEntryCursor.Write(query, 42, id));
            Assert.Equal(next, (query with { Cursor = cursor }).Hash());
            Assert.NotEqual(
                hash,
                (query with { ReasonCode = Refunded }).Hash()
            );
        }
    }

    [Fact]
    public void ACursorOfOneCodeIsRefusedWithAnother()
    {
        AuditEntryQuery query = new("default") { ReasonCode = Refunded };
        string cursor = AuditEntryCursor.Write(query, 42, Guid.NewGuid());
        Assert.Equal(
            42,
            AuditEntryCursor.Read(query with { Cursor = cursor }).Key
        );
        foreach (string? other in new[] { "order.approved", null })
        {
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                Assert
                    .Throws<AuditException>(() =>
                        AuditEntryCursor.Read(
                            query with
                            {
                                Cursor = cursor,
                                ReasonCode = other,
                            }
                        )
                    )
                    .Code
            );
        }
        // A code is no cursor: the recorded hashes differ.
        Assert.NotEqual(
            query.Hash(),
            new AuditEntryQuery("default") { Cursor = Refunded }.Hash()
        );
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(100, true)]
    [InlineData(0, false)]
    [InlineData(101, false)]
    public void ACodeHas1To100Characters(int length, bool valid) =>
        Assert.Equal(
            valid,
            new AuditEntryQuery("default")
            {
                ReasonCode = new string('a', length),
            }.IsValid()
        );

    [Fact]
    public void ACodeThatNoEntryCanHoldIsRefused()
    {
        foreach (string code in new[] { "a\0b", "a\ud800" })
        {
            Assert.False(
                new AuditEntryQuery("default") { ReasonCode = code }.IsValid()
            );
        }
    }

    [Fact]
    public void TheModelHasTheIndexOnlyWithItsCall()
    {
        using var plain = new CodeContext(Sqlite("unused"), false);
        using var indexed = new CodeContext(Sqlite("unused"), true);

        Assert.Equal(
            [
                "IX_audit_entries_ChainId_EntityType_EntityKey_RecordedUtcTicks_Id",
                "IX_audit_entries_ChainId_RecordedUtcTicks_Id",
            ],
            plain
                .Model.FindEntityType(typeof(AuditEntryRecord))!
                .GetIndexes()
                .Select(index => index.GetDatabaseName())
                .Order(StringComparer.Ordinal)
        );
        CreateIndexOperation created = Assert.IsType<CreateIndexOperation>(
            Assert.Single(
                indexed
                    .GetService<IMigrationsModelDiffer>()
                    .GetDifferences(Relational(plain), Relational(indexed))
            )
        );
        Assert.Equal((Index, "audit_entries"), (created.Name, created.Table));
        Assert.Equal(Columns, created.Columns);
        Assert.False(created.IsUnique);
        Assert.Null(created.Filter);
        Assert.Null(created.IsDescending);
    }

    [Fact]
    public void TheIndexNeedsTheTableAndItsPlace()
    {
        Assert.Contains(
            "ApplyTasselliAuditTables",
            Assert
                .Throws<InvalidOperationException>(() =>
                    new ModelBuilder().ApplyTasselliAuditReasonCodeIndex()
                )
                .Message,
            StringComparison.Ordinal
        );
        ModelBuilder twice = new ModelBuilder()
            .ApplyTasselliAuditTables()
            .ApplyTasselliAuditReasonCodeIndex();
        Assert.Throws<InvalidOperationException>(() =>
            twice.ApplyTasselliAuditReasonCodeIndex()
        );
        ModelBuilder own = new ModelBuilder().ApplyTasselliAuditTables();
        own.Entity<AuditEntryRecord>().HasIndex(Columns, "ix_of_the_host");
        Assert.Throws<InvalidOperationException>(() =>
            own.ApplyTasselliAuditReasonCodeIndex()
        );
    }

    // Two chains with the same codes, sealed but for the newest entry.
    private static async Task FiltersAsync(bool server)
    {
        await using var f = new AuditFixture(server);
        await f.InitializeAsync();
        string?[] codes =
        [
            Refunded,
            "order.approved",
            null,
            Refunded,
            "order.refunded.late",
            "Order.Refunded",
            Refunded,
        ];
        long start = AuditFixture.Start.UtcTicks;
        var ids = new List<Guid>();
        await using (AuditTestContext context = f.CreateDbContext())
        {
            for (int index = 0; index < codes.Length; index++)
            {
                AuditEntryRecord row = Row(
                    "default",
                    start + index,
                    codes[index]
                );
                ids.Add(row.Id);
                context.AddRange(row, Row("other", start + index, Refunded));
                if (index < codes.Length - 1)
                {
                    context.Add(
                        new AuditSealRecord
                        {
                            EntryId = row.Id,
                            ChainId = row.ChainId,
                            Sequence = index + 1,
                            PreviousHash = new string('0', 64),
                            ContentHash = new string('0', 64),
                            ChainHash = new string('0', 64),
                            Status = AuditSealStatus.Sealed,
                        }
                    );
                }
            }
            await context.SaveChangesAsync();
        }
        IAuditEntryReader reader = AuditEntryReaderTests.Reader(f);
        AuditEntryQuery query = new("default")
        {
            ReasonCode = Refunded,
            Limit = 1,
        };
        // SQL Server compares without regard to case by default.
        int[] found =
            server && TestServer.UsesSqlServer ? [6, 5, 3, 0] : [6, 3, 0];

        Assert.Equal(found.Select(index => ids[index]), await ReadAsync(query));
        Assert.Equal(
            found.Skip(1).Select(index => ids[index]),
            await ReadAsync(query with { Order = AuditEntryOrder.Sequence })
        );
        // With the other filters.
        Assert.Equal(
            [ids[3]],
            await ReadAsync(
                query with
                {
                    EntityType = "batch",
                    Action = AuditAction.Created,
                    FromUtc = AuditFixture.Start.AddTicks(1),
                    ToUtc = AuditFixture.Start.AddTicks(5),
                }
            )
        );
        Assert.Empty(await ReadAsync(query with { ReasonCode = "order" }));

        async Task<List<Guid>> ReadAsync(AuditEntryQuery page)
        {
            var read = new List<Guid>();
            while (true)
            {
                AuditEntryPage answer = (
                    await reader.ListAsync(page, default)
                )!;
                read.AddRange(answer.Items.Select(item => item.Id));
                if (answer.NextCursor is null)
                {
                    return read;
                }
                page = page with { Cursor = answer.NextCursor };
            }
        }
    }

    // Enough rows that a server prefers an index, and a code few of them have.
    private static async Task PlansAsync(bool server)
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-code-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var builder = new DbContextOptionsBuilder<CodeContext>();
        if (server)
        {
            TestServer.Use(builder, "code");
        }
        else
        {
            builder.UseSqlite("Data Source=" + path + ";Pooling=False");
        }
        DbContextOptions<CodeContext> options = builder.Options;
        try
        {
            await using (var context = new CodeContext(options, true))
            {
                await context.Database.EnsureCreatedAsync();
                string payload = "[" + new string(' ', 1_000) + "]";
                context.AddRange(
                    Enumerable
                        .Range(0, server ? 5_000 : 200)
                        .Select(index =>
                            Row(
                                "default",
                                AuditFixture.Start.UtcTicks + index,
                                index % 100 == 0 ? Refunded : "order.approved",
                                payload
                            )
                        )
                );
                await context.SaveChangesAsync();
                if (server)
                {
                    await context.Database.ExecuteSqlRawAsync(
                        TestServer.UsesSqlServer
                            ? "UPDATE STATISTICS audit_entries WITH FULLSCAN"
                            : "ANALYZE audit_entries"
                    );
                }
            }
            var plan = new FirstPlan(server);
            DbContextOptions<CodeContext> watched =
                new DbContextOptionsBuilder<CodeContext>(options)
                    .AddInterceptors(plan)
                    .Options;
            var services = new ServiceCollection();
            services.AddSingleton<IDbContextFactory<CodeContext>>(
                new CodeFactory(watched)
            );
            services.AddTasselliAuditEntryReader<CodeContext>();
            await using ServiceProvider provider =
                services.BuildServiceProvider();

            AuditEntryPage page = (
                await provider
                    .GetRequiredService<IAuditEntryReader>()
                    .ListAsync(
                        new AuditEntryQuery("default")
                        {
                            ReasonCode = Refunded,
                            Limit = 1,
                        },
                        default
                    )
            )!;

            Assert.Equal(Refunded, Assert.Single(page.Items).Reason?.Code);
            Assert.NotNull(page.NextCursor);
            Assert.Contains(Index, plan.Text, StringComparison.Ordinal);
            // The index gives the order too.
            foreach (string sort in new[] { "TEMP B-TREE", "Sort" })
            {
                Assert.DoesNotContain(
                    sort,
                    plan.Text,
                    StringComparison.Ordinal
                );
            }
        }
        finally
        {
            await using (var context = new CodeContext(options, true))
            {
                await context.Database.EnsureDeletedAsync();
            }
            File.Delete(path);
        }
    }

    private static AuditEntryRecord Row(
        string partition,
        long ticks,
        string? code,
        string payload = "[]"
    )
    {
        AuditEntryRecord row = AuditEntryReaderTests.Row(
            "Records:" + partition,
            "batch",
            ticks,
            payload
        );
        row.ReasonCode = code;
        return row;
    }

    private static DbContextOptions<CodeContext> Sqlite(string path) =>
        new DbContextOptionsBuilder<CodeContext>()
            .UseSqlite("Data Source=" + path)
            .Options;

    private static IRelationalModel Relational(DbContext context) =>
        context.GetService<IDesignTimeModel>().Model.GetRelationalModel();

    private sealed class CodeFactory(DbContextOptions<CodeContext> options)
        : IDbContextFactory<CodeContext>
    {
        public CodeContext CreateDbContext() => new(options, true);
    }

    private sealed class CodeContext(
        DbContextOptions<CodeContext> options,
        bool indexed
    ) : DbContext(options)
    {
        protected override void OnConfiguring(
            DbContextOptionsBuilder optionsBuilder
        ) =>
            optionsBuilder.ReplaceService<
                IModelCacheKeyFactory,
                FreshModelKeyFactory
            >();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliAuditTables();
            if (indexed)
            {
                modelBuilder.ApplyTasselliAuditReasonCodeIndex();
            }
        }
    }

    // The plan of the first query, taken on its own connection before it runs.
    private sealed class FirstPlan(bool server) : DbCommandInterceptor
    {
        public string Text { get; private set; } = "";

        [SuppressMessage(
            "Security",
            "CA2100",
            Justification = "The text EF Core is about to send."
        )]
        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (Text.Length > 0)
            {
                return result;
            }
            string sent = command.CommandText;
            bool sqlServer = server && TestServer.UsesSqlServer;
            if (sqlServer)
            {
                await ProfileAsync(command, "ON", cancellationToken);
            }
            else
            {
                command.CommandText =
                    (server ? "EXPLAIN " : "EXPLAIN QUERY PLAN ") + sent;
            }
            var lines = new List<string>();
            await using (
                DbDataReader reader = await command.ExecuteReaderAsync(
                    cancellationToken
                )
            )
            {
                if (sqlServer)
                {
                    // The profile follows the rows of the query.
                    await reader.NextResultAsync(cancellationToken);
                }
                int column =
                    sqlServer ? reader.GetOrdinal("StmtText")
                    : server ? 0
                    : 3;
                while (await reader.ReadAsync(cancellationToken))
                {
                    lines.Add(reader.GetString(column));
                }
            }
            // The first line of a profile is the text of the query.
            Text = string.Join('\n', sqlServer ? lines.Skip(1) : lines);
            command.CommandText = sent;
            if (sqlServer)
            {
                await ProfileAsync(command, "OFF", cancellationToken);
            }
            return result;
        }

        [SuppressMessage(
            "Security",
            "CA2100",
            Justification = "The text is a constant."
        )]
        private static async Task ProfileAsync(
            DbCommand command,
            string state,
            CancellationToken cancellationToken
        )
        {
            await using DbCommand set = command.Connection!.CreateCommand();
            set.CommandText = "SET STATISTICS PROFILE " + state;
            await set.ExecuteNonQueryAsync(cancellationToken);
        }
    }
}
