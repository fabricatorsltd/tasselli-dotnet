using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Tasselli.Workflows.Tests;

internal enum TicketPriority
{
    Low = 0,
    High = 1,
}

[Flags]
internal enum TicketChannels
{
    None = 0,
    Mail = 1,
}

internal sealed class Ticket
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string CompanyId { get; set; } = "";
    public string State { get; set; } = "";
    public DateTimeOffset? StateSince { get; set; }
    public DateTime? ClosedAt { get; set; }
    public string? TypeKey { get; set; }
    public string Subject { get; set; } = "Printer on fire";
    public string? Resolution { get; set; }
    public TicketPriority Priority { get; set; }
    public Guid? AssigneeId { get; set; }
    public Guid? TeamId { get; set; }
    public string? RequesterEmail { get; set; }
    public string? RequesterLocale { get; set; }
    public string? CategoryId { get; set; }
    public Guid? ParentId { get; set; }
    public Ticket? Parent { get; set; }
    public double Score { get; set; }
    public int Impact { get; set; }
    public TicketChannels Channels { get; set; }
}

internal sealed class TeamMember
{
    public Guid TeamId { get; set; }
    public Guid UserId { get; set; }
}

// What the effects of the tests add.
internal sealed class Note
{
    private static long _last;

    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string CompanyId { get; set; } = "";
    public string Text { get; set; } = "";

    // The order in which they were added.
    public long Place { get; set; } = Interlocked.Increment(ref _last);
}

// The database makes the key.
internal sealed class Order
{
    public int Id { get; set; }
    public string State { get; set; } = "";
}

[AuditedRecord]
internal sealed class Invoice
{
    public int Id { get; set; }
    public string Number { get; set; } = "";
}

// What a test changes in the model.
internal sealed record HelpdeskShape(
    bool Rows = false,
    bool Tables = true,
    bool Token = true,
    bool Audit = true
);

internal class HelpdeskDb(DbContextOptions options, HelpdeskShape shape)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        if (shape.Tables)
        {
            modelBuilder.ApplyTasselliWorkflows();
        }
        if (shape.Audit)
        {
            modelBuilder.ApplyTasselliAuditTables();
        }
        modelBuilder.Entity<Ticket>(ticket =>
        {
            ticket.Property(row => row.Id).ValueGeneratedNever();
            if (shape.Token)
            {
                ticket.HasWorkflowState(row => row.State);
            }
        });
        modelBuilder.Entity<Order>().HasWorkflowState(row => row.State);
        modelBuilder
            .Entity<TeamMember>()
            .HasKey(row => new { row.TeamId, row.UserId });
        modelBuilder
            .Entity<Note>()
            .Property(row => row.Id)
            .ValueGeneratedNever();
        modelBuilder
            .Entity<Invoice>()
            .IsAuditedRecord()
            .Property(row => row.Number)
            .IsConcurrencyToken();
        if (shape.Rows)
        {
            modelBuilder
                .Entity<Ticket>()
                .IsTenantOwned(this, row => row.CompanyId);
            modelBuilder
                .Entity<Note>()
                .IsTenantOwned(this, row => row.CompanyId);
            modelBuilder.Entity<TeamMember>().IsSharedByTenants();
            modelBuilder.Entity<Order>().IsSharedByTenants();
            modelBuilder.Entity<Invoice>().IsSharedByTenants();
        }
    }
}

// Each shape has a model of its own, and EF Core caches a model by type.
internal sealed class MainDb(DbContextOptions<MainDb> options)
    : HelpdeskDb(options, new HelpdeskShape());

internal sealed class RowsDb(DbContextOptions<RowsDb> options)
    : HelpdeskDb(options, new HelpdeskShape(Rows: true));

internal sealed class NoTablesDb(DbContextOptions<NoTablesDb> options)
    : HelpdeskDb(options, new HelpdeskShape(Tables: false));

internal sealed class NoTokenDb(DbContextOptions<NoTokenDb> options)
    : HelpdeskDb(options, new HelpdeskShape(Token: false));

internal sealed class EmptyDb(DbContextOptions<EmptyDb> options)
    : DbContext(options);
