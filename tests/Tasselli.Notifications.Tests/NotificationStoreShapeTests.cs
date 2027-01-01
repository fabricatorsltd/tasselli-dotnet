using System.Collections.Immutable;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;

namespace Tasselli.Integrations.Tests;

// The notification tables as the EF migration tooling generates them, and
// the inbox predicate's parameters, on SQL Server in process without a
// server; the provider runs of the same queries are tagged Postgres.
public sealed partial class NotificationStoreShapeTests
{
    private static readonly string[] Tables =
    [
        "notifications",
        "notification_texts",
        "notification_mentions",
        "notification_reads",
        "notification_read_marks",
        "notification_deliveries",
        "notification_recipients",
        "notification_digests",
        "notification_preferences",
        "notification_digest_settings",
        "notification_unsubscribe_targets",
    ];

    [Fact]
    public void SqlServerMigrationCreatesTheElevenTablesWithoutFilteredIndexes()
    {
        using var context = new ShapeContext(SqlServer());
        string sql = CreateScript(context);

        foreach (string table in Tables)
        {
            Assert.Contains(
                "CREATE TABLE [notify].[" + table + "]",
                sql,
                StringComparison.Ordinal
            );
        }
        Assert.Equal(11, CreateTable().Count(sql));
        Assert.DoesNotContain(" WHERE ", sql, StringComparison.Ordinal);
        Assert.Contains(
            "CREATE UNIQUE INDEX [IX_notifications_Scope_PublisherApp_SourceKey]",
            sql,
            StringComparison.Ordinal
        );
        // A digest target stores an empty type, so the unique index holds
        // on every provider.
        Assert.Contains(
            "[Type] nvarchar(160) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Params] nvarchar(2048) NULL",
            sql,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ThePushTableIsACallOfItsOwn()
    {
        using var context = new PushShapeContext(SqlServer());
        string sql = CreateScript(context);

        Assert.Equal(1, CreateTable().Count(sql));
        Assert.Contains(
            "CREATE TABLE [notify].[notification_pushes]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE UNIQUE INDEX [IX_notification_pushes_DeliveryId_SubjectKey_DeviceHash]",
            sql,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(" WHERE ", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void ACustomizedTableNameAndSchemaAreUsed()
    {
        using var context = new CustomContext(SqlServer());
        string sql = CreateScript(context);

        Assert.Contains(
            "CREATE TABLE [inbox].[items]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains("[Tenant] nvarchar(32)", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void TheInboxPredicateWith256GroupsAndManyTypesStaysBelowTheSqlServerParameterLimit()
    {
        using var context = new ShapeContext(SqlServer());
        ImmutableArray<InboxGroup> groups =
        [
            .. Enumerable
                .Range(0, NotificationKeys.MaximumGroupsPerReader)
                .Select(index => new InboxGroup(
                    "group-" + index,
                    DateTimeOffset.UnixEpoch.AddMinutes(index)
                )),
        ];
        string[] hidden =
        [
            .. Enumerable.Range(0, 2000).Select(index => "a.hidden" + index),
        ];
        string[] optIn =
        [
            .. Enumerable.Range(0, 2000).Select(index => "a.optin" + index),
        ];

        string sql = EfNotificationInbox
            .Visible(
                context,
                ["a/1", NotificationKeys.AccountScope],
                new string('a', 64),
                groups,
                1,
                hidden,
                optIn
            )
            .OrderByDescending(row => row.CreatedUtcTicks)
            .ThenByDescending(row => row.Id)
            .Take(51)
            .ToQueryString();

        int parameters = Declared().Count(sql);
        // 4000 registered type exclusions are constants: the parameters are
        // the 512 group values plus a fixed few, far below 2100.
        Assert.InRange(parameters, 2 * groups.Length, 2 * groups.Length + 16);
        // Every group key and join instant is its own parameter, never a
        // literal or a collection.
        string query = sql[sql.IndexOf("SELECT", StringComparison.Ordinal)..];
        Assert.DoesNotContain("group-", query, StringComparison.Ordinal);
        Assert.DoesNotContain("OPENJSON", sql, StringComparison.Ordinal);
    }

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

    private static DbContextOptions SqlServer() =>
        new DbContextOptionsBuilder()
            .UseSqlServer(
                "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
            )
            .Options;

    [GeneratedRegex(@"CREATE TABLE ")]
    private static partial Regex CreateTable();

    [GeneratedRegex(@"DECLARE @")]
    private static partial Regex Declared();

    private sealed class ShapeContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotifications("notify");
    }

    private sealed class PushShapeContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliNotificationPush("notify");
    }

    private sealed class CustomContext(DbContextOptions options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new NotificationConfiguration("inbox", "items", row =>
                    row.Property<string>("Tenant").HasMaxLength(32)
                )
            );
    }
}
