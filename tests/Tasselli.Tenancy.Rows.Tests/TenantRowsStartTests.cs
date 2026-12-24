using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// RFC 0017, Rows, with one database for all tenants: the start check.
public sealed partial class TenantRowsStartTests
{
    // The configuration of a host and what the message has to name. The
    // provider is SQL Server where SQLite has no such mapping; the server
    // does not exist, so a check that connected would fail.
    private static readonly Dictionary<
        string,
        (string Named, Action<ModelBuilder, DbContext> Model)
    > Refused = new()
    {
        ["an undeclared entity"] = (nameof(Loose), (model, _) =>
            model.Entity<Loose>()
        ),
        ["an undeclared view"] = (nameof(Loose), (model, _) =>
            model.Entity<Loose>().HasNoKey().ToView("loose")
        ),
        ["an undeclared join entity"] = ("InvoiceTag", (model, context) =>
        {
            Invoices(model, context);
            model.Entity<Tag>().IsTenantOwned(context, row => row.TenantId);
            model.Entity<Invoice>().HasMany(row => row.Tags).WithMany();
        }),
        ["an owned type in its own table"] = ("addresses", (model, context) =>
            Invoices(model, context)
                .OwnsOne(
                    row => row.Address,
                    address => address.ToTable("addresses")
                )
        ),
        ["owned rows in their own table"] = ("Leaf", (model, context) =>
            model
                .Entity<Branch>()
                .IsTenantOwned(context, row => row.TenantId)
                .OwnsMany(row => row.Leaves)
        ),
        ["table per type"] = ("Letter", (model, context) =>
        {
            model
                .Entity<Document>()
                .IsTenantOwned(context, row => row.TenantId)
                .UseTptMappingStrategy();
            model.Entity<Letter>();
        }),
        ["a split entity"] = ("invoice_numbers", (model, context) =>
            Invoices(model, context)
                .SplitToTable("invoice_numbers", table =>
                    table.Property(row => row.Number)
                )
        ),
        ["a stored procedure"] = (
            "nothing shows whether it compares the tenant",
            (model, context) =>
                Invoices(model, context)
                    .DeleteUsingStoredProcedure(procedure =>
                        procedure
                            .HasOriginalValueParameter(row => row.Id)
                            .HasOriginalValueParameter(row => row.TenantId)
                    )
        ),
        ["a shared entity in the table of a tenant"] = (
            nameof(InvoiceNote),
            (model, context) =>
            {
                Invoices(model, context).ToTable("invoices");
                EntityTypeBuilder<InvoiceNote> note = model
                    .Entity<InvoiceNote>()
                    .IsSharedByTenants()
                    .ToTable("invoices");
                note.HasOne<Invoice>()
                    .WithOne()
                    .HasForeignKey<InvoiceNote>(row => row.Id);
            }
        ),
        ["a filter taken away"] = (nameof(Invoice), (model, context) =>
            Invoices(model, context)
                .HasQueryFilter(
                    TenantRows.FilterName,
                    (System.Linq.Expressions.LambdaExpression?)null
                )
        ),
        ["a filter replaced"] = (nameof(Invoice), (model, context) =>
            Invoices(model, context)
                .HasQueryFilter(TenantRows.FilterName, row => row.Id > 0)
        ),
        // EF Core refuses this one itself.
        ["an unnamed filter next to it"] = (
            "anonymous and named query filters",
            (model, context) =>
                Invoices(model, context).HasQueryFilter(row => row.Id > 0)
        ),
        ["a column that is no concurrency token"] = (
            nameof(Invoice),
            (model, context) =>
                Invoices(model, context)
                    .Property(row => row.TenantId)
                    .IsConcurrencyToken(false)
        ),
        ["a column that can change"] = (nameof(Invoice), (model, context) =>
            Invoices(model, context)
                .Property(row => row.TenantId)
                .Metadata.SetAfterSaveBehavior(PropertySaveBehavior.Save)
        ),
        // Without the value of the row the database would store its default.
        ["a column that the database generates"] = (
            nameof(Invoice),
            (model, context) =>
                Invoices(model, context)
                    .Property(row => row.TenantId)
                    .HasDefaultValue("b")
                    .ValueGeneratedOnAddOrUpdate()
        ),
        ["a column that an insert leaves out"] = (
            nameof(Invoice),
            (model, context) =>
                Invoices(model, context)
                    .Property(row => row.TenantId)
                    .HasDefaultValue("b")
                    .Metadata.SetBeforeSaveBehavior(PropertySaveBehavior.Ignore)
        ),
        ["two declarations"] = (nameof(Invoice), (model, context) =>
            Invoices(model, context).IsSharedByTenants()
        ),
        ["a declaration on a derived type"] = (
            nameof(Letter),
            (model, context) =>
            {
                model.Entity<Document>().IsSharedByTenants();
                model
                    .Entity<Letter>()
                    .IsTenantOwned(context, row => row.TenantId);
            }
        ),
    };

    [Fact]
    public async Task A_model_that_leaves_rows_unprotected_stops_the_start()
    {
        foreach (
            (
                string name,
                (string named, Action<ModelBuilder, DbContext> model)
            ) in Refused
        )
        {
            using IHost host = Build(model);
            Exception? error = await Record.ExceptionAsync(() =>
                host.StartAsync()
            );
            Assert.True(
                error is InvalidOperationException
                    && error.Message.Contains(named, StringComparison.Ordinal),
                name + ": " + error
            );
        }
    }

    [Fact]
    public async Task Every_undeclared_entity_is_named_at_once()
    {
        using IHost host = Build(
            (model, context) =>
            {
                Invoices(model, context);
                model.Entity<Loose>();
                model.Entity<Tag>();
            }
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );

        Assert.Equal(
            "Declare with IsTenantOwned or IsSharedByTenants: Tag, Loose.",
            error.Message
        );
    }

    [Fact]
    public async Task A_model_with_the_tenant_in_every_table_starts()
    {
        using IHost host = Build(
            (model, context) =>
            {
                // The tables of Tasselli need no declaration.
                model.ApplyTasselliAuditTables();
                Invoices(model, context)
                    .OwnsOne(
                        row => row.Address,
                        address => address.ToTable("Invoice")
                    )
                    .OwnsOne(row => row.Terms, terms => terms.ToJson());
                model
                    .Entity<Document>()
                    .IsTenantOwned(context, row => row.TenantId)
                    .UseTpcMappingStrategy();
                model.Entity<Letter>();
                model.Entity<Contract>();
                model
                    .Entity<Branch>()
                    .IsTenantOwned(context, row =>
                        EF.Property<string>(row, "Shadow")
                    )
                    .OwnsMany(row => row.Leaves, leaf => leaf.ToJson());
                model.Entity<Loose>().IsSharedByTenants();
                // Nobody saves a view, and its queries are filtered.
                model
                    .Entity<Total>()
                    .IsTenantOwned(context, row => row.TenantId)
                    .HasNoKey()
                    .ToView("totals");
            }
        );

        await host.StartAsync();
        await host.StopAsync();
    }

    // A type of a new package would ask every host for a declaration.
    [Fact]
    public void The_tables_that_tasselli_maps_are_known()
    {
        DirectoryInfo? root = new(AppContext.BaseDirectory);
        while (
            root is not null
            && !File.Exists(Path.Combine(root.FullName, "Tasselli.slnx"))
        )
        {
            root = root.Parent;
        }
        string source = Path.Combine(root!.FullName, "src");
        var files = Directory
            .EnumerateFiles(source, "*.cs", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(source, path))
            .Where(path =>
                !path.Split(Path.DirectorySeparatorChar)
                    .Intersect(["obj", "bin"])
                    .Any()
            )
            .ToDictionary(
                path => path,
                path => File.ReadAllText(Path.Combine(source, path))
            );
        string[] mapped =
        [
            .. files
                .Values.SelectMany(text => Mapping().Matches(text))
                .Select(match => match.Groups[1].Value)
                .Distinct(),
        ];
        Assert.True(mapped.Length > 60, "The mappings were not found.");

        Assert.All(mapped, type =>
        {
            string project = Assert.Single(
                files
                    .Where(file =>
                        Regex.IsMatch(
                            file.Value,
                            @"\b(class|record) " + type + @"\b"
                        )
                    )
                    .Select(file =>
                        file.Key.Split(Path.DirectorySeparatorChar)[0]
                    )
                    .Distinct()
            );
            Assert.Contains(project, TenantRowsRules.Tables);
        });
    }

    [Fact]
    public async Task An_interceptor_after_the_check_stops_the_start()
    {
        using IHost late = Build(
            (model, context) => Invoices(model, context),
            after: services =>
                services.ConfigureDbContext<ShapeDb>(options =>
                    options.AddInterceptors(new HostInterceptor())
                )
        );
        Assert.Contains(
            "Call AddTasselliTenantRows after",
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    late.StartAsync()
                )
            ).Message,
            StringComparison.Ordinal
        );

        // In OnConfiguring, which runs after every registration.
        using IHost own = Build(
            (model, context) => Invoices(model, context),
            configuring: options =>
                options.AddInterceptors(new HostInterceptor())
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            own.StartAsync()
        );

        // Registered again, the check is the last one.
        using IHost again = Build(
            (model, context) => Invoices(model, context),
            after: services =>
                services
                    .ConfigureDbContext<ShapeDb>(options =>
                        options.AddInterceptors(new HostInterceptor())
                    )
                    .AddTasselliTenantRows<ShapeDb>()
        );
        await again.StartAsync();
        using (IServiceScope scope = again.Services.CreateScope())
        {
            Assert.Equal(
                [
                    typeof(TenantRowStamp),
                    typeof(HostInterceptor),
                    typeof(TenantRowCheck),
                ],
                scope
                    .ServiceProvider.GetRequiredService<ShapeDb>()
                    .GetService<IDbContextOptions>()
                    .FindExtension<CoreOptionsExtension>()!
                    .Interceptors!.Select(interceptor => interceptor.GetType())
            );
        }
        await again.StopAsync();
    }

    [Fact]
    public async Task Options_built_by_hand_stop_the_start()
    {
        using IHost host = Build(
            (model, context) => Invoices(model, context),
            after: services =>
                services.AddSingleton(
                    new DbContextOptionsBuilder<ShapeDb>()
                        .UseSqlite("Data Source=:memory:")
                        .Options
                )
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.StartAsync()
        );
    }

    [Fact]
    public async Task The_registration_brings_the_scope_and_keeps_the_one_of_the_host()
    {
        using IHost host = Build((model, context) => Invoices(model, context));
        Assert.NotNull(host.Services.GetRequiredService<ITenantScope>());

        var own = new OwnScope();
        using IHost other = Build(
            (model, context) => Invoices(model, context),
            before: services => services.AddSingleton<ITenantScope>(own)
        );
        Assert.Same(own, other.Services.GetRequiredService<ITenantScope>());
        await other.StartAsync();
        await other.StopAsync();
    }

    private static EntityTypeBuilder<Invoice> Invoices(
        ModelBuilder model,
        DbContext context
    ) =>
        model
            .Entity<Invoice>()
            .Ignore(row => row.Address)
            .Ignore(row => row.Terms)
            .Ignore(row => row.Country)
            .Ignore(row => row.Lines)
            .Ignore(row => row.Tags)
            .IsTenantOwned(context, row => row.TenantId);

    private static IHost Build(
        Action<ModelBuilder, DbContext> model,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null,
        Action<DbContextOptionsBuilder>? configuring = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddSingleton(new Shape(model, configuring));
        builder.Services.AddDbContext<ShapeDb>(options =>
            options
                .UseSqlServer("Server=none.invalid;Database=none")
                // One model for each shape instead of one for the type.
                .EnableServiceProviderCaching(false)
        );
        before?.Invoke(builder.Services);
        builder.Services.AddTasselliTenantRows<ShapeDb>();
        after?.Invoke(builder.Services);
        return builder.Build();
    }

    [GeneratedRegex(@"IEntityTypeConfiguration<(\w+)>")]
    private static partial Regex Mapping();

    private sealed record Shape(
        Action<ModelBuilder, DbContext> Model,
        Action<DbContextOptionsBuilder>? Configuring
    );

    private sealed class ShapeDb(DbContextOptions<ShapeDb> options, Shape shape)
        : DbContext(options)
    {
        protected override void OnConfiguring(
            DbContextOptionsBuilder optionsBuilder
        ) => shape.Configuring?.Invoke(optionsBuilder);

        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            shape.Model(modelBuilder, this);
    }

    private sealed class HostInterceptor : SaveChangesInterceptor;

    private sealed class OwnScope : ITenantScope
    {
        public string? Current => null;

        public Task RunAsync(
            string tenantId,
            Func<CancellationToken, Task> work,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Loose
    {
        public int Id { get; set; }
    }

    private sealed class Total
    {
        public string TenantId { get; set; } = "";

        public decimal Amount { get; set; }
    }

    private sealed class InvoiceNote
    {
        public int Id { get; set; }

        public string Note { get; set; } = "";
    }

    private sealed class Branch
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = "";

        public List<Leaf> Leaves { get; } = [];
    }

    private sealed class Leaf
    {
        public string Color { get; set; } = "";
    }
}
