using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery.EntityFrameworkCore;

/// <summary>Maps the table of the recovery after a restore.</summary>
public static class RecoveryModelBuilderExtensions
{
    /// <summary>
    /// Maps recovery_state, the one row that says which recovery the database
    /// went through. Call it in OnModelCreating of the context given to
    /// AddTasselliRecovery and generate a migration. Every process that
    /// registers the recovery reads the row; the first one to start adds it.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliRecovery(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new RecoveryStateConfiguration(schema)
        );
    }
}

internal sealed class RecoveryStateRecord
{
    /// <summary>The one key a row can have, so a database never has two states.</summary>
    public const short OnlyId = 1;

    public short Id { get; set; } = OnlyId;
    public string Environment { get; set; } = "";
    public int Generation { get; set; }
    public long? RestorePointUtcTicks { get; set; }
    public long? StoppedAtUtcTicks { get; set; }
    public RecoveryPurpose? Purpose { get; set; }
    public string Steps { get; set; } = "";
    public Guid? RunId { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }

    public override string ToString() => "[recovery state record]";
}

internal sealed class RecoveryStateConfiguration(string? schema = null)
    : IEntityTypeConfiguration<RecoveryStateRecord>
{
    public void Configure(EntityTypeBuilder<RecoveryStateRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("recovery_state", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Environment).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Steps).IsRequired();
    }
}
