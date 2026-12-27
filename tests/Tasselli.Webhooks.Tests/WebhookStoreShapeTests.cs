using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookStoreShapeTests
{
    [Fact]
    public void TheModelHasSixTablesAndNoFilterOrCheckConstraint()
    {
        using WebhookStoreFixture.WebhookContext context = new(
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>()
                .UseSqlite("Data Source=:memory:")
                .Options,
            0
        );
        IEntityType[] types =
        [
            .. context
                .GetService<IDesignTimeModel>()
                .Model.GetEntityTypes()
                // The fixture maps the identity row of a tenant database too.
                .Where(type => type.ClrType != typeof(TenantIdentityRecord)),
        ];
        Assert.Equal(
            [
                "webhook_attempts",
                "webhook_deliveries",
                "webhook_message_subjects",
                "webhook_messages",
                "webhook_secrets",
                "webhook_subscriptions",
            ],
            types.Select(type => type.GetTableName()!).Order()
        );
        foreach (IEntityType type in types)
        {
            Assert.Empty(type.GetCheckConstraints());
            Assert.All(type.GetIndexes(), index =>
                Assert.Null(index.GetFilter())
            );
        }
    }

    // What a host that mapped the tables of 0.37.0 finds in its next
    // migration: one nullable column with no default, on every provider.
    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void AnExistingDatabaseNeedsOneNullableColumn(string provider)
    {
        using var before = new PreviousContext(
            Options<PreviousContext>(provider)
        );
        using var after = new CurrentContext(Options<CurrentContext>(provider));

        MigrationOperation operation = Assert.Single(
            after
                .GetService<IMigrationsModelDiffer>()
                .GetDifferences(
                    before
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel(),
                    after
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel()
                )
        );

        AddColumnOperation column = Assert.IsType<AddColumnOperation>(
            operation
        );
        Assert.Equal("webhook_subscriptions", column.Table);
        Assert.Equal("VerifiedUtcTicks", column.Name);
        Assert.Equal(typeof(long), column.ClrType);
        Assert.True(column.IsNullable);
        Assert.Null(column.DefaultValue);
        Assert.Null(column.DefaultValueSql);
    }

    // The call of the groups adds its table and nothing else; a host without
    // the call keeps the model above.
    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public void TheCallOfTheGroupsAddsOneTable(string provider)
    {
        using var before = new CurrentContext(
            Options<CurrentContext>(provider)
        );
        using var after = new GroupsContext(Options<GroupsContext>(provider));

        IReadOnlyList<MigrationOperation> operations = after
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel(),
                after.GetService<IDesignTimeModel>().Model.GetRelationalModel()
            );

        Assert.Equal(2, operations.Count);
        CreateTableOperation table = Assert.IsType<CreateTableOperation>(
            operations[0]
        );
        Assert.Equal("webhook_scope_groups", table.Name);
        Assert.Equal(
            [("Scope", 200, false), ("Group", 200, false)],
            table.Columns.Select(column =>
                (column.Name, column.MaxLength ?? 0, column.IsNullable)
            )
        );
        Assert.Equal(["Scope"], table.PrimaryKey!.Columns);
        Assert.Empty(table.CheckConstraints);
        Assert.Empty(table.ForeignKeys);
        CreateIndexOperation index = Assert.IsType<CreateIndexOperation>(
            operations[1]
        );
        Assert.Equal("webhook_scope_groups", index.Table);
        Assert.Equal(["Group", "Scope"], index.Columns);
        Assert.False(index.IsUnique);
        Assert.Null(index.Filter);
    }

    // As the guide shows it: a host finds the tables by their names, without a
    // type of the package, and the migration keeps its annotation.
    [Fact]
    public void AHostAnnotatesTheTablesThroughTheModel()
    {
        using var context = new AnnotatedContext(
            Options<AnnotatedContext>("postgres")
        );

        CreateTableOperation[] tables =
        [
            .. context
                .GetService<IMigrationsModelDiffer>()
                .GetDifferences(
                    null,
                    context
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel()
                )
                .OfType<CreateTableOperation>(),
        ];

        Assert.Equal(6, tables.Length);
        Assert.All(
            context.GetService<IDesignTimeModel>().Model.GetEntityTypes(),
            entity => Assert.Equal("webhook_app", entity["App:Reader"])
        );
        Assert.All(tables, table =>
            Assert.Equal("rows of one scope", table.Comment)
        );
    }

    [Fact]
    public void TheUniqueSourceKeyFitsTheSqlServerKeyLimit()
    {
        using WebhookStoreFixture.WebhookContext context = new(
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>()
                .UseSqlite("Data Source=:memory:")
                .Options,
            0
        );
        IEntityType messages = context.Model.FindEntityType(
            typeof(WebhookMessageRecord)
        )!;
        IIndex unique = Assert.Single(messages.GetIndexes(), index =>
            index.IsUnique
        );
        int characters = unique.Properties.Sum(property =>
            property.GetMaxLength() ?? 0
        );
        // nvarchar is two bytes a character; the key limit is 900 bytes.
        Assert.True(characters <= 400);
        Assert.True(characters * 2 <= 900);
    }

    [Fact]
    public void EveryRecordHidesItsFieldsFromToString()
    {
        Assert.Equal(
            "[webhook subscription record]",
            new WebhookSubscriptionRecord
            {
                Url = "https://x/secret",
            }.ToString()
        );
        Assert.Equal(
            "[webhook secret record]",
            new WebhookSecretRecord { Protected = "cipher" }.ToString()
        );
        Assert.Equal(
            "[webhook message record]",
            new WebhookMessageRecord().ToString()
        );
    }

    [Fact]
    public void TheJitterStaysBetweenHalfTheCeilingAndTheCeiling()
    {
        var options = new WebhookOptions();
        foreach (int attempt in new[] { 1, 2, 3, 5, 10, 20, 40 })
        {
            TimeSpan ceiling = WebhookRetry.Ceiling(attempt, options);
            Assert.True(ceiling <= options.MaximumBackoff);
            foreach (double jitter in new[] { 0, 0.25, 0.5, 1 })
            {
                TimeSpan delay = WebhookRetry.Delay(
                    attempt,
                    options,
                    null,
                    () => jitter
                );
                Assert.InRange(delay, ceiling / 2, ceiling);
            }
            TimeSpan random = WebhookRetry.Delay(attempt, options, null);
            Assert.InRange(random, ceiling / 2, ceiling);
        }
        Assert.Equal(
            TimeSpan.FromSeconds(10),
            WebhookRetry.Ceiling(1, options)
        );
        Assert.Equal(
            TimeSpan.FromSeconds(20),
            WebhookRetry.Ceiling(2, options)
        );
        Assert.Equal(TimeSpan.FromHours(2), WebhookRetry.Ceiling(30, options));
        Assert.Equal(
            TimeSpan.FromSeconds(5),
            WebhookRetry.Delay(1, options, null, () => 0)
        );
    }

    [Fact]
    public void RetryAfterOnlyLengthensTheDelay()
    {
        var options = new WebhookOptions();
        // Attempt 1 waits 5 to 10 seconds, attempt 8 waits 640 to 1280.
        Assert.Equal(TimeSpan.FromSeconds(90), Delay(1, 90, 1));
        Assert.Equal(TimeSpan.FromHours(1), Delay(1, 172_800, 0));
        foreach (double asked in new[] { -50, 0, 1, 90, 639 })
        {
            Assert.Equal(TimeSpan.FromSeconds(640), Delay(8, asked, 0));
        }
        Assert.Equal(TimeSpan.FromSeconds(1000), Delay(8, 1000, 0));
        Assert.Equal(TimeSpan.FromSeconds(1280), Delay(8, 1000, 1));
        // The hour bounds what the receiver asks for, not the backoff.
        Assert.Equal(options.MaximumBackoff, Delay(20, 172_800, 1));

        TimeSpan Delay(int attempt, double asked, double jitter) =>
            WebhookRetry.Delay(
                attempt,
                options,
                TimeSpan.FromSeconds(asked),
                () => jitter
            );
    }

    internal static DbContextOptions<T> Options<T>(string provider)
        where T : DbContext
    {
        var builder = new DbContextOptionsBuilder<T>();
        _ = provider switch
        {
            "sqlite" => builder.UseSqlite("Data Source=:memory:"),
            "postgres" => builder.UseNpgsql("Host=postgres.invalid"),
            _ => builder.UseSqlServer("Server=sqlserver.invalid"),
        };
        return builder.Options;
    }

    private sealed class GroupsContext(DbContextOptions<GroupsContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliWebhooks().ApplyTasselliWebhookGroups();
    }

    private sealed class AnnotatedContext(
        DbContextOptions<AnnotatedContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliWebhooks("webhooks");
            foreach (
                IMutableEntityType entity in modelBuilder
                    .Model.GetEntityTypes()
                    .Where(entity => entity.GetSchema() == "webhooks")
                    .ToArray()
            )
            {
                modelBuilder
                    .Entity(entity.ClrType)
                    .HasAnnotation("App:Reader", "webhook_app")
                    .ToTable(table => table.HasComment("rows of one scope"));
            }
        }
    }

    private sealed class CurrentContext(
        DbContextOptions<CurrentContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliWebhooks();
    }

    // The tables before RFC 0015.
    private sealed class PreviousContext(
        DbContextOptions<PreviousContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder
                .ApplyTasselliWebhooks()
                .Entity<WebhookSubscriptionRecord>()
                .Ignore(row => row.VerifiedUtcTicks);
    }
}
