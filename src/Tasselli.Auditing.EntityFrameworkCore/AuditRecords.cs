using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>One operation audit entry; insert-only, never updated, not even by the sealer.</summary>
public sealed class AuditEntryRecord
{
    public Guid Id { get; set; }
    public string ChainId { get; set; } = "";
    public long RecordedUtcTicks { get; set; }
    public AuditStream Stream { get; set; }
    public AuditAction Action { get; set; }
    public string EntityType { get; set; } = "";

    /// <summary>Key values as a canonical JSON array.</summary>
    public string EntityKey { get; set; } = "";
    public string PerformedByKey { get; set; } = "";
    public AuditActorKind ActorKind { get; set; }
    public string? OnBehalfOfKey { get; set; }
    public Guid? SessionId { get; set; }
    public string? DisplayName { get; set; }
    public string? ReasonCode { get; set; }
    public string? ReasonText { get; set; }
    public string? Authority { get; set; }
    public string? CorrelationId { get; set; }
    public Guid TransactionId { get; set; }
    public Guid? TargetEntryId { get; set; }
    public int PayloadVersion { get; set; }
    public string Payload { get; set; } = "";
    public string ContentHash { get; set; } = "";

    public AuditRecordContent ToContent() =>
        new(
            Id,
            ChainId,
            RecordedUtcTicks,
            (int)Stream,
            (int)Action,
            EntityType,
            EntityKey,
            PerformedByKey,
            (int)ActorKind,
            OnBehalfOfKey,
            SessionId,
            DisplayName,
            ReasonCode,
            ReasonText,
            Authority,
            CorrelationId,
            TransactionId,
            TargetEntryId,
            PayloadVersion,
            Payload
        );

    public override string ToString() => "[audit entry record]";
}

/// <summary>Sealer queue row; no evidentiary value. Inserted with the entry, deleted at sealing.</summary>
public sealed class AuditPendingRecord
{
    public Guid EntryId { get; set; }
    public string ChainId { get; set; } = "";
    public long RecordedUtcTicks { get; set; }

    public override string ToString() => "[audit pending record]";
}

/// <summary>One sealed position; insert-only. ContentHash is the recomputed hash.</summary>
public sealed class AuditSealRecord
{
    public Guid EntryId { get; set; }
    public string ChainId { get; set; } = "";
    public long Sequence { get; set; }
    public string PreviousHash { get; set; } = "";
    public string ContentHash { get; set; } = "";
    public string ChainHash { get; set; } = "";
    public AuditSealStatus Status { get; set; }
    public long SealedUtcTicks { get; set; }

    public AuditSeal ToSeal() =>
        new(
            EntryId,
            ChainId,
            Sequence,
            PreviousHash,
            ContentHash,
            ChainHash,
            Status,
            SealedUtcTicks
        );

    public override string ToString() => "[audit seal record]";
}

/// <summary>Chain head and sealer lease; rebuildable from the seals.</summary>
public sealed class AuditChainHeadRecord
{
    public string ChainId { get; set; } = "";
    public long Sequence { get; set; }
    public string ChainHash { get; set; } = "";
    public string? LeaseOwner { get; set; }
    public long? LeaseUntilUtcTicks { get; set; }
    public long Version { get; set; }

    public override string ToString() => "[audit chain head record]";
}

/// <summary>Signed checkpoint; insert-only except the single receipt write.</summary>
public sealed class AuditCheckpointRecord
{
    public Guid Id { get; set; }
    public string ChainId { get; set; } = "";
    public long Sequence { get; set; }
    public string ChainHash { get; set; } = "";
    public long CreatedUtcTicks { get; set; }
    public string KeyId { get; set; } = "";
    public string Algorithm { get; set; } = "";
    public string Signature { get; set; } = "";
    public string? ExternalReceipt { get; set; }

    public AuditCheckpoint ToCheckpoint() =>
        new(
            Id,
            ChainId,
            Sequence,
            ChainHash,
            CreatedUtcTicks,
            KeyId,
            Algorithm,
            Signature
        )
        {
            ExternalReceipt = ExternalReceipt,
        };

    public override string ToString() => "[audit checkpoint record]";
}

/// <summary>
/// One signed retirement: the chain's positions up to ThroughSequence were
/// deleted through the checkpoint at that sequence. Insert-only except the
/// single receipt write.
/// </summary>
public sealed class AuditRetirementRecord
{
    public Guid Id { get; set; }
    public string ChainId { get; set; } = "";
    public long ThroughSequence { get; set; }
    public string ThroughChainHash { get; set; } = "";
    public Guid CheckpointId { get; set; }
    public long CheckpointCreatedUtcTicks { get; set; }
    public long RetiredUtcTicks { get; set; }
    public Guid AccessEventId { get; set; }
    public long EntriesRetired { get; set; }
    public string KeyId { get; set; } = "";
    public string Algorithm { get; set; } = "";
    public string Signature { get; set; } = "";
    public string? ExternalReceipt { get; set; }

    public AuditRetirement ToRetirement() =>
        new(
            Id,
            ChainId,
            ThroughSequence,
            ThroughChainHash,
            CheckpointId,
            CheckpointCreatedUtcTicks,
            RetiredUtcTicks,
            AccessEventId,
            EntriesRetired,
            KeyId,
            Algorithm,
            Signature
        )
        {
            ExternalReceipt = ExternalReceipt,
        };

    public override string ToString() => "[audit retirement record]";
}

/// <summary>Maps audit_entries. No filter, check constraint or SQL default.</summary>
public sealed class AuditEntryConfiguration(
    string? schema = null,
    string table = "audit_entries"
) : IEntityTypeConfiguration<AuditEntryRecord>
{
    public void Configure(EntityTypeBuilder<AuditEntryRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        AuditTables.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.EntityType).IsRequired().HasMaxLength(256);
        builder.Property(row => row.EntityKey).IsRequired().HasMaxLength(256);
        builder
            .Property(row => row.PerformedByKey)
            .IsRequired()
            .HasMaxLength(128);
        builder.Property(row => row.OnBehalfOfKey).HasMaxLength(128);
        builder.Property(row => row.DisplayName).HasMaxLength(256);
        builder
            .Property(row => row.ReasonCode)
            .HasMaxLength(AuditReason.MaximumCodeLength);
        builder
            .Property(row => row.ReasonText)
            .HasMaxLength(AuditReason.MaximumTextLength);
        builder.Property(row => row.Authority).HasMaxLength(256);
        builder.Property(row => row.CorrelationId).HasMaxLength(64);
        builder
            .Property(row => row.Payload)
            .IsRequired()
            .HasMaxLength(AuditPayload.MaximumLength);
        builder.Property(row => row.ContentHash).IsRequired().HasMaxLength(64);
        builder.HasIndex(row => new
        {
            row.ChainId,
            row.RecordedUtcTicks,
            row.Id,
        });
        builder.HasIndex(row => new
        {
            row.ChainId,
            row.EntityType,
            row.EntityKey,
            row.RecordedUtcTicks,
            row.Id,
        });
    }
}

public sealed class AuditPendingConfiguration(
    string? schema = null,
    string table = "audit_pending"
) : IEntityTypeConfiguration<AuditPendingRecord>
{
    public void Configure(EntityTypeBuilder<AuditPendingRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        AuditTables.Table(builder, schema, table);
        builder.HasKey(row => row.EntryId);
        builder.Property(row => row.EntryId).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.HasIndex(row => new
        {
            row.ChainId,
            row.RecordedUtcTicks,
            row.EntryId,
        });
    }
}

/// <summary>Maps audit_seals with a restricting FK to audit_entries; maps the entries too.</summary>
public sealed class AuditSealConfiguration(
    string? schema = null,
    string table = "audit_seals"
) : IEntityTypeConfiguration<AuditSealRecord>
{
    public void Configure(EntityTypeBuilder<AuditSealRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        AuditTables.Table(builder, schema, table);
        builder.HasKey(row => row.EntryId);
        builder.Property(row => row.EntryId).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.PreviousHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ContentHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ChainHash).IsRequired().HasMaxLength(64);
        builder.HasIndex(row => new { row.ChainId, row.Sequence }).IsUnique();
        builder
            .HasOne<AuditEntryRecord>()
            .WithMany()
            .HasForeignKey(row => row.EntryId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class AuditChainHeadConfiguration(
    string? schema = null,
    string table = "audit_chain_heads"
) : IEntityTypeConfiguration<AuditChainHeadRecord>
{
    public void Configure(EntityTypeBuilder<AuditChainHeadRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        AuditTables.Table(builder, schema, table);
        builder.HasKey(row => row.ChainId);
        builder
            .Property(row => row.ChainId)
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.ChainHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.LeaseOwner).HasMaxLength(128);
        builder.Property(row => row.Version).IsConcurrencyToken();
    }
}

public sealed class AuditCheckpointConfiguration(
    string? schema = null,
    string table = "audit_checkpoints"
) : IEntityTypeConfiguration<AuditCheckpointRecord>
{
    public void Configure(EntityTypeBuilder<AuditCheckpointRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        AuditTables.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.ChainHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.KeyId).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Algorithm).IsRequired().HasMaxLength(16);
        builder.Property(row => row.Signature).IsRequired().HasMaxLength(256);
        builder.Property(row => row.ExternalReceipt).HasMaxLength(16384);
        builder.HasIndex(row => new { row.ChainId, row.Sequence }).IsUnique();
    }
}

/// <summary>
/// Maps audit_retirements; a rerun finds the row of its chain and sequence
/// through the unique index instead of inserting a second one.
/// </summary>
public sealed class AuditRetirementConfiguration(
    string? schema = null,
    string table = "audit_retirements"
) : IEntityTypeConfiguration<AuditRetirementRecord>
{
    public void Configure(EntityTypeBuilder<AuditRetirementRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        AuditTables.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder
            .Property(row => row.ThroughChainHash)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.KeyId).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Algorithm).IsRequired().HasMaxLength(16);
        builder.Property(row => row.Signature).IsRequired().HasMaxLength(256);
        builder.Property(row => row.ExternalReceipt).HasMaxLength(16384);
        builder
            .HasIndex(row => new { row.ChainId, row.ThroughSequence })
            .IsUnique();
    }
}

public static class AuditModelExtensions
{
    /// <summary>Applies the five operation audit table configurations under one schema.</summary>
    public static ModelBuilder ApplyTasselliAuditTables(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new AuditEntryConfiguration(schema))
            .ApplyConfiguration(new AuditPendingConfiguration(schema))
            .ApplyConfiguration(new AuditSealConfiguration(schema))
            .ApplyConfiguration(new AuditChainHeadConfiguration(schema))
            .ApplyConfiguration(new AuditCheckpointConfiguration(schema));
    }

    /// <summary>
    /// Applies audit_retirements. Every context that retires, verifies or
    /// exports a retired chain maps it; without it a retired chain reads
    /// from sequence 1 and reports the retired positions as missing.
    /// </summary>
    public static ModelBuilder ApplyTasselliAuditRetirements(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new AuditRetirementConfiguration(schema)
        );
    }

    /// <summary>
    /// Applies audit_verifications, the table of
    /// AddTasselliAuditVerifications, in the context that records the audit
    /// inspections.
    /// </summary>
    public static ModelBuilder ApplyTasselliAuditVerifications(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new AuditVerificationConfiguration(schema)
        );
    }

    /// <summary>
    /// Adds the index (ChainId, ReasonCode, RecordedUtcTicks, Id) to
    /// audit_entries, for AuditEntryQuery.ReasonCode in the Recorded order.
    /// Call it after ApplyTasselliAuditTables. Every audited row then costs
    /// one more index write; without it the filter answers the same, slower.
    /// </summary>
    public static ModelBuilder ApplyTasselliAuditReasonCodeIndex(
        this ModelBuilder modelBuilder
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        string[] columns =
        [
            nameof(AuditEntryRecord.ChainId),
            nameof(AuditEntryRecord.ReasonCode),
            nameof(AuditEntryRecord.RecordedUtcTicks),
            nameof(AuditEntryRecord.Id),
        ];
        IMutableEntityType entries = modelBuilder.Model.FindEntityType(
            typeof(AuditEntryRecord)
        )
            ?? throw new InvalidOperationException(
                "Call ApplyTasselliAuditTables before ApplyTasselliAuditReasonCodeIndex."
            );
        if (
            entries
                .GetIndexes()
                .Any(index =>
                    index
                        .Properties.Select(property => property.Name)
                        .SequenceEqual(columns)
                )
        )
        {
            throw new InvalidOperationException(
                "The audit entries already have the index of ApplyTasselliAuditReasonCodeIndex."
            );
        }
        modelBuilder.Entity<AuditEntryRecord>().HasIndex(columns);
        return modelBuilder;
    }
}

internal static class AuditTables
{
    public static void Table<T>(
        EntityTypeBuilder<T> builder,
        string? schema,
        string table
    )
        where T : class
    {
        if (string.IsNullOrWhiteSpace(table) || table.Length > 128)
        {
            throw new ArgumentException("Invalid table name.", nameof(table));
        }
        builder.ToTable(table, schema);
    }
}
