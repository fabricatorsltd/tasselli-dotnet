using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Presence;
using Tasselli.Infrastructure.Presence;

namespace Tasselli.Presence.Tests;

// presence_entries as the EF migration tooling generates it on SQL Server,
// in process without a server.
public sealed class PresenceStoreShapeTests
{
    [Fact]
    public void SqlServerCreatesTheTableWithItsKeyAndUnfilteredIndexes()
    {
        using ShapeContext context = new(
            new DbContextOptionsBuilder<ShapeContext>()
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
            "CREATE TABLE [app].[presence_entries]",
            sql,
            StringComparison.Ordinal
        );
        foreach (
            string column in (string[])
                [
                    "[ResourceKey] varchar(64) NOT NULL",
                    "[SessionId] uniqueidentifier NOT NULL",
                    "[ClientId] varchar(64) NOT NULL",
                    "[SubjectAuthority] nvarchar(128) NOT NULL",
                    "[SubjectUserId] uniqueidentifier NOT NULL",
                    "[State] int NOT NULL",
                    "[PresenceGroup] varchar(32) NOT NULL",
                    "[JoinedUtcTicks] bigint NOT NULL",
                    "[SeenUtcTicks] bigint NOT NULL",
                    "[ExpiresUtcTicks] bigint NOT NULL",
                    "PRIMARY KEY ([ResourceKey], [SessionId], [ClientId])",
                    "[IX_presence_entries_ExpiresUtcTicks]",
                    "[IX_presence_entries_SessionId]",
                    "[IX_presence_entries_SubjectUserId_SubjectAuthority]",
                ]
        )
        {
            Assert.Contains(column, sql, StringComparison.Ordinal);
        }
        Assert.DoesNotContain(" WHERE ", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void TheStoreNeedsAFactoryAndTheMapping()
    {
        Assert.Throws<OptionsValidationException>(() => Options(_ => { }));
        Assert.Throws<OptionsValidationException>(() =>
            Options(
                services => services.AddDbContextFactory<ShapeContext>(Sqlite),
                bare: true
            )
        );
        Assert.True(
            Options(services =>
                    services.AddDbContextFactory<ShapeContext>(Sqlite)
                )
                .IsValid()
        );
    }

    private static PresenceOptions Options(
        Action<IServiceCollection> register,
        bool bare = false
    )
    {
        ServiceCollection services = new();
        services.AddLogging();
        services.AddTasselliPresence();
        register(services);
        if (bare)
        {
            services.AddDbContextFactory<BareContext>(Sqlite);
            services.AddTasselliPresenceStore<BareContext>();
        }
        else
        {
            services.AddTasselliPresenceStore<ShapeContext>();
        }
        using ServiceProvider provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<PresenceOptions>>().Value;
    }

    private static void Sqlite(DbContextOptionsBuilder options) =>
        options.UseSqlite("Data Source=:memory:");

    internal sealed class ShapeContext(DbContextOptions<ShapeContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new PresenceEntryConfiguration("app")
            );
    }

    internal sealed class BareContext(DbContextOptions<BareContext> options)
        : DbContext(options);
}
