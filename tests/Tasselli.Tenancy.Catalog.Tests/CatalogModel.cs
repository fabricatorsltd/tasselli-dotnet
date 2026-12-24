using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

[AuditedRecord]
internal sealed class Member
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public string Name { get; set; } = "";

    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class Note
{
    public int Id { get; set; }

    public string Text { get; set; } = "";
}

// The account database: the catalog, and the features of the account side.
internal sealed class AccountDb(DbContextOptions<AccountDb> options)
    : DbContext(options)
{
    public DbSet<Member> Members => Set<Member>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliTenantCatalog();
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.ApplyTasselliNotifications();
        modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
        modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration());
        modelBuilder.Entity<Member>(member =>
        {
            member.Property(row => row.Version).IsConcurrencyToken();
            member.IsAuditedRecord(options => options.EntityType("member"));
        });
    }
}

// The database of one tenant.
internal sealed class TenantDb(DbContextOptions<TenantDb> options)
    : DbContext(options)
{
    public DbSet<Note> Notes => Set<Note>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliTenantIdentity();
        modelBuilder.Entity<Note>();
    }
}

// Two contexts of a host that forgot a mapping.
internal sealed class BareAccountDb(DbContextOptions<BareAccountDb> options)
    : DbContext(options);

internal sealed class BareTenantDb(DbContextOptions<BareTenantDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.Entity<Note>();
}
