using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// The chain position data of one authentication_audit row, written in the
/// same SaveChanges; insert-only and kept as long as the event. Commitment
/// is copied from the access context row, so the chain stays verifiable when
/// that row is pruned or erased. ContentHash is the hash computed at write
/// time, which lets the sealer flag a row edited before sealing.
/// </summary>
public sealed class AuthenticationAuditChainRecord
{
    public Guid AuditId { get; set; }
    public string ChainId { get; set; } = "";
    public long OccurredUtcTicks { get; set; }
    public Guid? SessionId { get; set; }
    public string? Commitment { get; set; }
    public string ContentHash { get; set; } = "";

    public override string ToString() => "[authentication audit chain record]";
}

/// <summary>
/// What an inspection event (Audit.Exported, Audit.Verified,
/// Audit.Revealed, Audit.Viewed, Audit.Retired) inspected; written with its
/// authentication_audit row when mapped. Insert-only.
/// </summary>
public sealed class AuthenticationAuditInspectionRecord
{
    public Guid AuditId { get; set; }
    public string ChainId { get; set; } = "";
    public long FromSequence { get; set; }
    public long ToSequence { get; set; }

    /// <summary>
    /// "JsonLines" or "Csv" for exports, "retire" for retirements, "reveal:"
    /// or "view:" plus the query hash for reveals and views (at most 80
    /// characters); null for verifications.
    /// </summary>
    public string? Format { get; set; }
    public bool IncludesProtectedValues { get; set; }

    /// <summary>The human present (the staff member when impersonating).</summary>
    public string? PerformedByKey { get; set; }

    /// <summary>Impersonation: the subject whose session was used.</summary>
    public string? OnBehalfOfKey { get; set; }

    public override string ToString() =>
        "[authentication audit inspection record]";
}

/// <summary>
/// What an action confirmation event (Authentication.ActionConfirmed,
/// Authentication.ActionConfirmationLocked,
/// Authentication.ActionTicketConsumed, Authentication.ActionTicketRejected)
/// confirmed; written with its authentication_audit row and committed into
/// the event's content hash. Codes and lowercase hex digests only.
/// Insert-only, and kept with its event by subject erasure.
/// </summary>
public sealed class AuthenticationAuditActionRecord
{
    public Guid AuditId { get; set; }
    public string Action { get; set; } = "";

    /// <summary>The kind of the first target in ordinal order; null when the event carries no targets.</summary>
    public string? ResourceKind { get; set; }

    /// <summary>SHA-256 of "action-target:" and each target id, in ordinal target order, comma-separated.</summary>
    public string? TargetDigests { get; set; }
    public string RequestDigest { get; set; } = "";
    public string StateDigest { get; set; } = "";

    /// <summary>SHA-256 of "action-operation:" and the operation key; null without one.</summary>
    public string? OperationDigest { get; set; }

    /// <summary>The step-up method used at verification; null when the session's own authentication met the requirement.</summary>
    public string? Method { get; set; }

    public override string ToString() => "[authentication audit action record]";
}

/// <summary>Sealer queue row of the access stream; no evidentiary value.</summary>
public sealed class AccessPendingRecord
{
    public Guid AuditId { get; set; }
    public string ChainId { get; set; } = "";
    public long OccurredUtcTicks { get; set; }

    public override string ToString() => "[access pending record]";
}

/// <summary>One sealed access event; insert-only. ContentHash is the recomputed hash.</summary>
public sealed class AccessSealRecord
{
    public Guid AuditId { get; set; }
    public string ChainId { get; set; } = "";
    public long Sequence { get; set; }
    public string PreviousHash { get; set; } = "";
    public string ContentHash { get; set; } = "";
    public string ChainHash { get; set; } = "";
    public AuditSealStatus Status { get; set; }
    public long SealedUtcTicks { get; set; }

    public AuditSeal ToSeal() =>
        new(
            AuditId,
            ChainId,
            Sequence,
            PreviousHash,
            ContentHash,
            ChainHash,
            Status,
            SealedUtcTicks
        );

    public override string ToString() => "[access seal record]";
}

/// <summary>Access chain head and sealer lease; rebuildable from the seals.</summary>
public sealed class AccessChainHeadRecord
{
    public string ChainId { get; set; } = "";
    public long Sequence { get; set; }
    public string ChainHash { get; set; } = "";
    public string? LeaseOwner { get; set; }
    public long? LeaseUntilUtcTicks { get; set; }
    public long Version { get; set; }

    public override string ToString() => "[access chain head record]";
}

/// <summary>Signed access checkpoint; insert-only except the single receipt write.</summary>
public sealed class AccessCheckpointRecord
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

    public override string ToString() => "[access checkpoint record]";
}

/// <summary>Maps authentication_audit_chain. No FK, matching authentication_audit.</summary>
public sealed class AuthenticationAuditChainConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AuthenticationAuditChainRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationAuditChainRecord> builder
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_audit_chain", schema);
        builder.HasKey(row => row.AuditId);
        builder.Property(row => row.AuditId).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.Commitment).HasMaxLength(64);
        builder.Property(row => row.ContentHash).IsRequired().HasMaxLength(64);
        builder.HasIndex(row => new { row.ChainId, row.OccurredUtcTicks });
    }
}

public sealed class AccessPendingConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AccessPendingRecord>
{
    public void Configure(EntityTypeBuilder<AccessPendingRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("access_pending", schema);
        builder.HasKey(row => row.AuditId);
        builder.Property(row => row.AuditId).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.HasIndex(row => new
        {
            row.ChainId,
            row.OccurredUtcTicks,
            row.AuditId,
        });
    }
}

/// <summary>Maps access_seals with a restricting FK to authentication_audit.</summary>
public sealed class AccessSealConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AccessSealRecord>
{
    public void Configure(EntityTypeBuilder<AccessSealRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("access_seals", schema);
        builder.HasKey(row => row.AuditId);
        builder.Property(row => row.AuditId).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.PreviousHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ContentHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ChainHash).IsRequired().HasMaxLength(64);
        builder.HasIndex(row => new { row.ChainId, row.Sequence }).IsUnique();
        builder
            .HasOne<AuthenticationAuditRecord>()
            .WithMany()
            .HasForeignKey(row => row.AuditId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class AccessChainHeadConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AccessChainHeadRecord>
{
    public void Configure(EntityTypeBuilder<AccessChainHeadRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("access_chain_heads", schema);
        builder.HasKey(row => row.ChainId);
        builder
            .Property(row => row.ChainId)
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.ChainHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.LeaseOwner).HasMaxLength(128);
        builder.Property(row => row.Version).IsConcurrencyToken();
    }
}

public sealed class AccessCheckpointConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AccessCheckpointRecord>
{
    public void Configure(EntityTypeBuilder<AccessCheckpointRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("access_checkpoints", schema);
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

/// <summary>Maps authentication_audit_inspection. No FK, matching authentication_audit.</summary>
public sealed class AuthenticationAuditInspectionConfiguration(
    string? schema = null
) : IEntityTypeConfiguration<AuthenticationAuditInspectionRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationAuditInspectionRecord> builder
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_audit_inspection", schema);
        builder.HasKey(row => row.AuditId);
        builder.Property(row => row.AuditId).ValueGeneratedNever();
        builder
            .Property(row => row.ChainId)
            .IsRequired()
            .HasMaxLength(AuditChains.MaximumChainIdLength);
        builder.Property(row => row.Format).HasMaxLength(80);
        builder.Property(row => row.PerformedByKey).HasMaxLength(128);
        builder.Property(row => row.OnBehalfOfKey).HasMaxLength(128);
    }
}

/// <summary>Maps authentication_audit_action. No FK, matching authentication_audit.</summary>
public sealed class AuthenticationAuditActionConfiguration(
    string? schema = null
) : IEntityTypeConfiguration<AuthenticationAuditActionRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationAuditActionRecord> builder
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_audit_action", schema);
        builder.HasKey(row => row.AuditId);
        builder.Property(row => row.AuditId).ValueGeneratedNever();
        builder.Property(row => row.Action).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ResourceKind).HasMaxLength(64);
        // At most 100 digests of 64 characters and their commas.
        builder.Property(row => row.TargetDigests).HasMaxLength(6499);
        builder
            .Property(row => row.RequestDigest)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.StateDigest).IsRequired().HasMaxLength(64);
        builder.Property(row => row.OperationDigest).HasMaxLength(64);
        builder.Property(row => row.Method).HasMaxLength(32);
    }
}

public static class AccessChainModelExtensions
{
    /// <summary>
    /// Applies the access chain tables (authentication_audit_chain,
    /// access_pending, access_seals, access_chain_heads, access_checkpoints)
    /// under one schema. The context must also map
    /// AuthenticationAuditConfiguration; the access context table is
    /// independent and optional.
    /// </summary>
    public static ModelBuilder ApplyTasselliAccessChainTables(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(
                new AuthenticationAuditChainConfiguration(schema)
            )
            .ApplyConfiguration(new AccessPendingConfiguration(schema))
            .ApplyConfiguration(new AccessSealConfiguration(schema))
            .ApplyConfiguration(new AccessChainHeadConfiguration(schema))
            .ApplyConfiguration(new AccessCheckpointConfiguration(schema));
    }
}
