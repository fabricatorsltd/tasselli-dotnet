using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Tenancy;

/// <summary>Maps the row that says which tenant a database belongs to.</summary>
public static class TenantIdentityModelBuilderExtensions
{
    /// <summary>
    /// Maps tenancy_identity in the context of the tenant databases. Its one
    /// row holds a hash of the tenant id, the index, a random instance id and
    /// the schema version. Only the process that creates and migrates the
    /// databases writes it, as their owner: give every other login SELECT and
    /// nothing else on the table. Put it in the first migration.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliTenantIdentity(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new TenantIdentityConfiguration(schema)
        );
    }
}

internal sealed class TenantIdentityRecord
{
    /// <summary>The one key a row can have, so a database never holds two identities.</summary>
    public const short OnlyId = 1;

    public short Id { get; set; } = OnlyId;
    public string TenantIdHash { get; set; } = "";
    public short Index { get; set; }
    public Guid InstanceId { get; set; }
    public int SchemaVersion { get; set; }

    public override string ToString() => "[tenant identity record]";
}

internal sealed class TenantIdentityConfiguration(string? schema = null)
    : IEntityTypeConfiguration<TenantIdentityRecord>
{
    public void Configure(EntityTypeBuilder<TenantIdentityRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("tenancy_identity", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        // 64 lowercase hex characters.
        builder
            .Property(row => row.TenantIdHash)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
    }
}
