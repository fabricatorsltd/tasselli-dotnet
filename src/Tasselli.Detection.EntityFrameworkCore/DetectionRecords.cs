using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Detection.EntityFrameworkCore;

// One of the 64 encrypted decoy registry shards; Version is the CAS token.
internal sealed class DecoyRegistryShardRecord
{
    public int ShardId { get; set; }
    public string KeyId { get; set; } = "";
    public byte[] Ciphertext { get; set; } = [];
    public long Version { get; set; }
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[decoy registry shard record]";
}

// One sealed signal; insert-only except retention purge and erasure. The
// only clear times are buckets, SubjectTag is a per-bucket tag (SubjectTags;
// random for rows without a subject) and PlacementTag is random.
internal sealed class SecuritySignalRecord
{
    public Guid Id { get; set; }
    public long HourBucket { get; set; }
    public string? SubjectTag { get; set; }
    public string? PlacementTag { get; set; }
    public byte[] Sealed { get; set; } = [];
    public Guid? DrillRunId { get; set; }
    public long ExpiresBucket { get; set; }

    public override string ToString() => "[security signal record]";
}

// A deduplication or cap counter; Key is always an HMAC.
internal sealed class SecurityAlertMarkerRecord
{
    public string Key { get; set; } = "";
    public Guid? AlertId { get; set; }
    public int Count { get; set; }
    public int DeliveredCount { get; set; }
    public long WindowEndBucket { get; set; }
    public long ExpiresBucket { get; set; }
    public Guid? DrillRunId { get; set; }

    public override string ToString() => "[security alert marker record]";
}

// One alert for one sink. Exact due and lease times exist only while the
// row is leased or waits for a retry; completion resets them.
internal sealed class SecurityAlertDeliveryRecord
{
    public Guid Id { get; set; }
    public Guid AlertId { get; set; }
    public string Sink { get; set; } = "";
    public AlertDeliveryState State { get; set; }
    public int Attempts { get; set; }
    public long DueUtcTicks { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }
    public int? LastStatusCode { get; set; }

    // A failure class, never text.
    public int? LastFailure { get; set; }
    public byte[] Sealed { get; set; } = [];
    public long CreatedBucket { get; set; }
    public long? CompletedBucket { get; set; }
    public Guid? DrillRunId { get; set; }

    public override string ToString() => "[security alert delivery record]";
}

internal sealed class DecoyRegistryShardConfiguration(
    string? schema = null,
    string table = DetectionTableNames.Registry
) : IEntityTypeConfiguration<DecoyRegistryShardRecord>
{
    public void Configure(EntityTypeBuilder<DecoyRegistryShardRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        DetectionTables.Table(builder, schema, table);
        builder.HasKey(row => row.ShardId);
        builder.Property(row => row.ShardId).ValueGeneratedNever();
        builder
            .Property(row => row.KeyId)
            .IsRequired()
            .HasMaxLength(DetectionTables.TagLength);
        builder
            .Property(row => row.Ciphertext)
            .IsRequired()
            .HasMaxLength(DetectionTables.RegistryCiphertextBytes);
        builder.Property(row => row.Version).IsConcurrencyToken();
    }
}

internal sealed class SecuritySignalConfiguration(
    string? schema = null,
    string table = DetectionTableNames.Signals
) : IEntityTypeConfiguration<SecuritySignalRecord>
{
    public void Configure(EntityTypeBuilder<SecuritySignalRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        DetectionTables.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.SubjectTag)
            .HasMaxLength(DetectionTables.TagLength);
        builder
            .Property(row => row.PlacementTag)
            .HasMaxLength(DetectionTables.TagLength);
        builder
            .Property(row => row.Sealed)
            .IsRequired()
            .HasMaxLength(DetectionTables.SealedSignalBytes);
        builder.HasIndex(row => row.HourBucket);
        builder.HasIndex(row => row.ExpiresBucket);
        builder.HasIndex(row => new { row.SubjectTag, row.HourBucket });
        builder.HasIndex(row => row.DrillRunId);
    }
}

internal sealed class SecurityAlertMarkerConfiguration(
    string? schema = null,
    string table = DetectionTableNames.Markers
) : IEntityTypeConfiguration<SecurityAlertMarkerRecord>
{
    public void Configure(EntityTypeBuilder<SecurityAlertMarkerRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        DetectionTables.Table(builder, schema, table);
        builder.HasKey(row => row.Key);
        builder
            .Property(row => row.Key)
            .ValueGeneratedNever()
            .HasMaxLength(DetectionTables.TagLength);
        builder.HasIndex(row => row.WindowEndBucket);
        builder.HasIndex(row => row.ExpiresBucket);
        builder.HasIndex(row => row.DrillRunId);
    }
}

internal sealed class SecurityAlertDeliveryConfiguration(
    string? schema = null,
    string table = DetectionTableNames.Deliveries
) : IEntityTypeConfiguration<SecurityAlertDeliveryRecord>
{
    public void Configure(
        EntityTypeBuilder<SecurityAlertDeliveryRecord> builder
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        DetectionTables.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.Sink)
            .IsRequired()
            .HasMaxLength(DetectionTables.SinkNameLength);
        builder
            .Property(row => row.Sealed)
            .IsRequired()
            .HasMaxLength(DetectionTables.SealedAlertBytes);
        builder.HasIndex(row => new { row.State, row.DueUtcTicks });
        builder.HasIndex(row => new { row.State, row.LeaseExpiresUtcTicks });
        builder.HasIndex(row => row.DrillRunId);
    }
}

internal static class DetectionTables
{
    public const int TagLength = 64;
    public const int SinkNameLength = 64;

    // 1,024 and 4,096 padded plaintext bytes plus a 12-byte nonce and a
    // 16-byte tag.
    public const int SealedSignalBytes = 1052;
    public const int SealedAlertBytes = 4124;

    // The 4 MiB registry cap plus nonce and tag.
    public const int RegistryCiphertextBytes = 4 * 1024 * 1024 + 28;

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
