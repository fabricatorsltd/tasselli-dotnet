using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

internal interface ITenantRow
{
    string TenantId { get; set; }
}

internal sealed class Country
{
    public int Id { get; set; }

    public string Name { get; set; } = "";

    public List<Invoice> Invoices { get; } = [];
}

internal sealed class Invoice : ITenantRow
{
    public int Id { get; set; }

    public string TenantId { get; set; } = "";

    public string Number { get; set; } = "";

    public bool Archived { get; set; }

    public int? CountryId { get; set; }

    public Country? Country { get; set; }

    public Address? Address { get; set; }

    public Terms? Terms { get; set; }

    public List<InvoiceLine> Lines { get; } = [];

    public List<Tag> Tags { get; } = [];
}

internal sealed class Address
{
    public string City { get; set; } = "";
}

internal sealed class Terms
{
    public int Days { get; set; }
}

internal sealed class InvoiceLine : ITenantRow
{
    public int Id { get; set; }

    public string TenantId { get; set; } = "";

    public int InvoiceId { get; set; }

    public string Text { get; set; } = "";
}

internal sealed class LineNote : ITenantRow
{
    public int Id { get; set; }

    public string TenantId { get; set; } = "";

    public int LineId { get; set; }
}

internal sealed class Tag : ITenantRow
{
    public int Id { get; set; }

    public string TenantId { get; set; } = "";

    public string Name { get; set; } = "";
}

internal abstract class Document : ITenantRow
{
    public int Id { get; set; }

    public string TenantId { get; set; } = "";

    public string Title { get; set; } = "";
}

internal sealed class Contract : Document
{
    public int Years { get; set; }
}

internal sealed class Letter : Document
{
    public string? Subject { get; set; }
}

// The tenant is a Guid and part of the key, and of the key of the rooms.
internal sealed class Site
{
    public Guid TenantId { get; set; }

    public int Id { get; set; }

    public string Name { get; set; } = "";

    public List<Room> Rooms { get; } = [];

    public List<Desk> Desks { get; } = [];
}

internal sealed class Room
{
    public Guid TenantId { get; set; }

    public int SiteId { get; set; }

    public int Number { get; set; }

    public string Name { get; set; } = "";

    public Site? Site { get; set; }
}

// The tenant is part of the relation to the site and not of the key.
internal sealed class Desk
{
    public int Id { get; set; }

    public Guid TenantId { get; set; }

    public int SiteId { get; set; }
}

// One row for each tenant.
internal sealed class TenantSettings
{
    public Guid TenantId { get; set; }

    public string Theme { get; set; } = "";
}

internal sealed class RowsDb(DbContextOptions<RowsDb> options)
    : DbContext(options)
{
    public const string ArchivedFilter = "archived";

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Country>(country =>
        {
            country.IsSharedByTenants();
            country.Property(row => row.Id).ValueGeneratedNever();
        });
        modelBuilder.Entity<Invoice>(invoice =>
        {
            invoice.HasQueryFilter(ArchivedFilter, row => !row.Archived);
            invoice.OwnsOne(row => row.Address);
            invoice.OwnsOne(row => row.Terms, terms => terms.ToJson());
            invoice.HasMany(row => row.Lines).WithOne();
            invoice
                .HasMany(row => row.Tags)
                .WithMany()
                .UsingEntity<Dictionary<string, object>>(
                    "InvoiceTag",
                    join =>
                        join.HasOne<Tag>().WithMany().HasForeignKey("TagId"),
                    join =>
                        join.HasOne<Invoice>()
                            .WithMany()
                            .HasForeignKey("InvoiceId"),
                    join =>
                    {
                        join.IsTenantOwned(this, row =>
                            EF.Property<string>(row, "TenantId")
                        );
                        join.Property<string>("TenantId").HasMaxLength(128);
                    }
                );
        });
        Owned<Invoice>(modelBuilder);
        Owned<InvoiceLine>(modelBuilder);
        Owned<LineNote>(modelBuilder);
        modelBuilder
            .Entity<LineNote>()
            .HasOne<InvoiceLine>()
            .WithMany()
            .HasForeignKey(row => row.LineId);
        Owned<Tag>(modelBuilder);
        Owned<Document>(modelBuilder);
        modelBuilder.Entity<Contract>();
        modelBuilder.Entity<Letter>();
        modelBuilder.Entity<Site>(site =>
        {
            site.IsTenantOwned(this, row => row.TenantId);
            site.HasKey(row => new { row.TenantId, row.Id });
            site.Property(row => row.Id).ValueGeneratedNever();
            site.HasMany(row => row.Rooms)
                .WithOne(row => row.Site)
                .HasForeignKey(row => new { row.TenantId, row.SiteId });
            site.HasMany(row => row.Desks)
                .WithOne()
                .HasForeignKey(row => new { row.TenantId, row.SiteId });
        });
        modelBuilder.Entity<Desk>().IsTenantOwned(this, row => row.TenantId);
        modelBuilder.Entity<Room>(room =>
        {
            room.IsTenantOwned(this, row => row.TenantId);
            room.HasKey(row => new
            {
                row.TenantId,
                row.SiteId,
                row.Number,
            });
        });
        modelBuilder.Entity<TenantSettings>(settings =>
        {
            settings.HasKey(row => row.TenantId);
            settings.IsTenantOwned(this, row => row.TenantId);
        });
    }

    // What a host with many entities writes once: the property comes from an
    // interface.
    private void Owned<T>(ModelBuilder modelBuilder)
        where T : class, ITenantRow =>
        modelBuilder
            .Entity<T>()
            .IsTenantOwned(this, row => row.TenantId)
            .Property(row => row.TenantId)
            .HasMaxLength(128);
}
