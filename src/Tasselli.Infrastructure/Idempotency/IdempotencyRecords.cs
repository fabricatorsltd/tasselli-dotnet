using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Infrastructure.Idempotency;

/// <summary>Maps the table of the Idempotency-Key store.</summary>
public static class IdempotencyModelBuilderExtensions
{
    /// <summary>
    /// Maps idempotency_requests. Apply it to the context of
    /// AddTasselliIdempotencyStore and, with a database for each tenant, to the
    /// context of the tenant databases too; generate the migrations with EF
    /// tooling. No filter, check constraint, SQL default or foreign key.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliIdempotency(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new IdempotencyConfiguration(schema)
        );
    }
}

internal enum IdempotencyState
{
    Processing = 0,
    Completed = 1,
}

internal sealed class IdempotencyRecord
{
    // The hash holds the tenant and the caller, and keeps keys that differ
    // only in case apart under any collation.
    public string KeyHash { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string Operation { get; set; } = "";
    public string? TenantId { get; set; }
    public string? SubjectKey { get; set; }
    public IdempotencyState State { get; set; }
    public Guid LeaseToken { get; set; }
    public long LeaseExpiresUtcTicks { get; set; }
    public long CreatedUtcTicks { get; set; }

    // The window end of a completed request; for one that runs, a day after
    // its lease ends. The purge deletes rows past it.
    public long ExpiresUtcTicks { get; set; }

    // Null also for a completed request whose response is not recorded.
    public byte[]? ProtectedResponse { get; set; }

    public override string ToString() => "[idempotency record]";
}

internal sealed class IdempotencyConfiguration(string? schema = null)
    : IEntityTypeConfiguration<IdempotencyRecord>
{
    public const string Table = "idempotency_requests";

    private const int HashLength = 64;

    public void Configure(EntityTypeBuilder<IdempotencyRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable(Table, schema);
        builder.HasKey(row => row.KeyHash);
        builder
            .Property(row => row.KeyHash)
            .ValueGeneratedNever()
            .HasMaxLength(HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.Fingerprint)
            .IsRequired()
            .HasMaxLength(HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.Operation)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder.Property(row => row.TenantId).HasMaxLength(128);
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(HashLength)
            .IsUnicode(false);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.SubjectKey);
    }
}
