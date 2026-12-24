using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design.Internal;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Design;
using Microsoft.EntityFrameworkCore.Scaffolding;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// RFC 0017, Rows, with one database for all tenants: what the design tools of
// EF Core make of a declared model.
public sealed class TenantRowsDesignTests
{
    [Fact]
    public void Tables_that_exist_need_no_migration_when_they_are_declared()
    {
        using (var pending = new MigratedDb())
        {
            Assert.False(pending.Database.HasPendingModelChanges());
        }

        // The generator behind dotnet ef migrations add can write the
        // declarations, too. It takes a snapshot that was compared for none.
        using var context = new MigratedDb();
        using IServiceScope design = Design(context);
        ScaffoldedMigration migration = design
            .ServiceProvider.GetRequiredService<IMigrationsScaffolder>()
            .ScaffoldMigration("Next", "Tests");
        Assert.DoesNotContain(
            "migrationBuilder.",
            migration.MigrationCode,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Tasselli:TenantOwned\", \"TenantId\"",
            migration.SnapshotCode,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void The_declarations_change_no_table_in_any_database()
    {
        foreach (
            Action<DbContextOptionsBuilder> database in (Action<DbContextOptionsBuilder>[])
                [
                    options => options.UseSqlite("Data Source=:memory:"),
                    options => options.UseNpgsql("Host=none.invalid"),
                    options => options.UseSqlServer("Server=none.invalid"),
                ]
        )
        {
            using var before = new BeforeDb(database);
            using var after = new AfterDb(database);

            Assert.Empty(
                after
                    .GetService<IMigrationsModelDiffer>()
                    .GetDifferences(Tables(before), Tables(after))
            );
        }

        static IRelationalModel Tables(DbContext context) =>
            context.GetService<IDesignTimeModel>().Model.GetRelationalModel();
    }

    // The documentation of TenantRows says so; a version of EF Core that can
    // write one needs a look at how it calls the filter.
    [Fact]
    public void Ef_core_writes_no_compiled_model()
    {
        using var context = new MigratedDb();
        using IServiceScope design = Design(context);
        var options = new CompiledModelCodeGenerationOptions
        {
            ContextType = typeof(MigratedDb),
            ModelNamespace = "Generated",
            Language = "C#",
        };
        IModel model = context.GetService<IDesignTimeModel>().Model;
        ICompiledModelCodeGenerator generator = design
            .ServiceProvider.GetRequiredService<ICompiledModelCodeGeneratorSelector>()
            .Select(options);

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                generator.GenerateModel(model, options)
            );

        Assert.Contains(
            "query filter",
            error.Message,
            StringComparison.OrdinalIgnoreCase
        );
    }

    private static IServiceScope Design(DbContext context)
    {
#pragma warning disable EF1001 // The design services have no public entry.
        return new DesignTimeServicesBuilder(
            typeof(MigratedDb).Assembly,
            typeof(MigratedDb).Assembly,
            new OperationReporter(null),
            []
        )
            .Build(context)
            .CreateScope();
#pragma warning restore EF1001
    }

    internal sealed class Note
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = "";

        public string Text { get; set; } = "";
    }

    internal sealed class Badge
    {
        public Guid TenantId { get; set; }

        public int Id { get; set; }
    }

    internal sealed class Color
    {
        public int Id { get; set; }
    }

    // Keyed by its tenant only, which EF Core would otherwise generate.
    internal sealed class Choice
    {
        public Guid TenantId { get; set; }
    }

    internal class BeforeDb(Action<DbContextOptionsBuilder> database)
        : DbContext
    {
        protected override void OnConfiguring(
            DbContextOptionsBuilder optionsBuilder
        ) => database(optionsBuilder);

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<Note>();
            modelBuilder
                .Entity<Badge>()
                .HasKey(row => new { row.TenantId, row.Id });
            modelBuilder.Entity<Choice>().HasKey(row => row.TenantId);
            modelBuilder.Entity<Color>();
        }
    }

    internal sealed class AfterDb(Action<DbContextOptionsBuilder> database)
        : BeforeDb(database)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder
                .Entity<Note>()
                .IsTenantOwned(this, row => row.TenantId);
            modelBuilder
                .Entity<Badge>()
                .IsTenantOwned(this, row => row.TenantId);
            modelBuilder
                .Entity<Choice>()
                .IsTenantOwned(this, row => row.TenantId);
            modelBuilder.Entity<Color>().IsSharedByTenants();
        }
    }

    internal sealed class MigratedDb : DbContext
    {
        protected override void OnConfiguring(
            DbContextOptionsBuilder optionsBuilder
        ) => optionsBuilder.UseSqlite("Data Source=:memory:");

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder
                .Entity<Note>()
                .ToTable("notes")
                .IsTenantOwned(this, row => row.TenantId);
            modelBuilder.Entity<Badge>(badge =>
            {
                badge.ToTable("badges");
                badge.HasKey(row => new { row.TenantId, row.Id });
                badge.IsTenantOwned(this, row => row.TenantId);
            });
            modelBuilder.Entity<Color>().ToTable("colors").IsSharedByTenants();
        }
    }

    // What dotnet ef migrations add wrote for these tables before their
    // entities were declared.
    [DbContext(typeof(MigratedDb))]
    internal sealed class MigratedDbSnapshot : ModelSnapshot
    {
        protected override void BuildModel(ModelBuilder modelBuilder)
        {
            modelBuilder.HasAnnotation("ProductVersion", "10.0.16");
            modelBuilder.Entity(
                "Tasselli.Integrations.Tests.TenantRowsDesignTests+Note",
                b =>
                {
                    b.Property<int>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("INTEGER");
                    b.Property<string>("TenantId")
                        .IsRequired()
                        .HasColumnType("TEXT");
                    b.Property<string>("Text")
                        .IsRequired()
                        .HasColumnType("TEXT");
                    b.HasKey("Id");
                    b.ToTable("notes", (string?)null);
                }
            );
            modelBuilder.Entity(
                "Tasselli.Integrations.Tests.TenantRowsDesignTests+Badge",
                b =>
                {
                    b.Property<Guid>("TenantId").HasColumnType("TEXT");
                    b.Property<int>("Id").HasColumnType("INTEGER");
                    b.HasKey("TenantId", "Id");
                    b.ToTable("badges", (string?)null);
                }
            );
            modelBuilder.Entity(
                "Tasselli.Integrations.Tests.TenantRowsDesignTests+Color",
                b =>
                {
                    b.Property<int>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("INTEGER");
                    b.HasKey("Id");
                    b.ToTable("colors", (string?)null);
                }
            );
        }
    }
}
