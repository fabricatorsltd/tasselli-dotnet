using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Tenancy.Catalog;

/// <summary>
/// Maps the four tables of the tenant catalog. No filter, check constraint,
/// SQL default or foreign key; generate the migration with EF tooling.
/// </summary>
public static class TenantCatalogModelBuilderExtensions
{
    /// <summary>
    /// Maps tenancy_databases, tenancy_connections, tenancy_sealer_connections
    /// and tenancy_retention_connections under one schema, in the account
    /// context. Each access role has a table of its own because a database
    /// grants work per table: every process needs SELECT on the first two, and
    /// only the audit sealer or the retention on the table of its role.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliTenantCatalog(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new TenantDatabaseConfiguration(schema))
            .ApplyConfiguration(
                new TenantApplicationConnectionConfiguration(schema)
            )
            .ApplyConfiguration(new TenantSealerConnectionConfiguration(schema))
            .ApplyConfiguration(
                new TenantRetentionConnectionConfiguration(schema)
            );
    }
}

// Stored as a number: never renumber.
internal enum TenantState
{
    Provisioning = 0,
    Active = 1,
    Suspended = 2,
    Retired = 3,
}

// The last step of a creation or an adoption that was recorded. Stored as a
// number: never renumber. A run that goes on after Migrated migrates again,
// because only the identity row stores the schema version.
internal enum TenantProvisioningStep
{
    Reserved = 1,
    Connected = 2,
    Examined = 3,
    Migrated = 4,
    Identified = 5,
    Opened = 6,
    Completed = 7,
}

// One tenant database. A row is never deleted, so its index and its tenant id
// are never used again.
internal sealed class TenantDatabaseRecord
{
    public short Index { get; set; }

    public string TenantId
    {
        get;
        set
        {
            field = value;
            TenantIdHash = TenantIdHashes.Of(value);
        }
    } = "";

    // Set with TenantId. The unique key uses it, so an id finds its own row on
    // every database, whatever the column collation. A new id that differs from
    // a stored one only in case or spaces at the end is refused before.
    public string TenantIdHash { get; set; } = TenantIdHashes.Of("");
    public TenantState State { get; set; }
    public TenantProvisioningStep Step { get; set; }

    // The host gave the database: a creation never goes on with its steps.
    public bool Adopted { get; set; }

    // Written to the identity row of the database too.
    public Guid InstanceId { get; set; }
    public Guid? LeaseOwner { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }
    public long Version { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[tenant database record]";
}

// The sealed connection of one access role. CredentialVersion grows with each
// connection that replaces another; sealing the same one again keeps it.
internal abstract class TenantConnectionRecord
{
    public short Index { get; set; }
    public long CredentialVersion { get; set; }
    public string Sealed { get; set; } = "";
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[tenant connection record]";
}

internal sealed class TenantApplicationConnectionRecord
    : TenantConnectionRecord;

internal sealed class TenantSealerConnectionRecord : TenantConnectionRecord;

internal sealed class TenantRetentionConnectionRecord : TenantConnectionRecord;

internal sealed class TenantDatabaseConfiguration(string? schema = null)
    : IEntityTypeConfiguration<TenantDatabaseRecord>
{
    public void Configure(EntityTypeBuilder<TenantDatabaseRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("tenancy_databases", schema);
        builder.HasKey(row => row.Index);
        builder.Property(row => row.Index).ValueGeneratedNever();
        builder.Property(row => row.TenantId).IsRequired().HasMaxLength(128);
        builder
            .Property(row => row.TenantIdHash)
            .IsRequired()
            .HasMaxLength(TenantIdHashes.Length)
            .IsUnicode(false);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder.HasIndex(row => row.TenantIdHash).IsUnique();
    }
}

internal sealed class TenantApplicationConnectionConfiguration(
    string? schema = null
) : IEntityTypeConfiguration<TenantApplicationConnectionRecord>
{
    public void Configure(
        EntityTypeBuilder<TenantApplicationConnectionRecord> builder
    ) =>
        TenantConnectionColumns.Configure(
            builder,
            "tenancy_connections",
            schema
        );
}

internal sealed class TenantSealerConnectionConfiguration(string? schema = null)
    : IEntityTypeConfiguration<TenantSealerConnectionRecord>
{
    public void Configure(
        EntityTypeBuilder<TenantSealerConnectionRecord> builder
    ) =>
        TenantConnectionColumns.Configure(
            builder,
            "tenancy_sealer_connections",
            schema
        );
}

internal sealed class TenantRetentionConnectionConfiguration(
    string? schema = null
) : IEntityTypeConfiguration<TenantRetentionConnectionRecord>
{
    public void Configure(
        EntityTypeBuilder<TenantRetentionConnectionRecord> builder
    ) =>
        TenantConnectionColumns.Configure(
            builder,
            "tenancy_retention_connections",
            schema
        );
}

internal static class TenantConnectionColumns
{
    public static void Configure<T>(
        EntityTypeBuilder<T> builder,
        string table,
        string? schema
    )
        where T : TenantConnectionRecord
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable(table, schema);
        builder.HasKey(row => row.Index);
        builder.Property(row => row.Index).ValueGeneratedNever();
        builder.Property(row => row.CredentialVersion).IsConcurrencyToken();
        builder
            .Property(row => row.Sealed)
            .IsRequired()
            .HasMaxLength(TenantConnectionSeal.MaximumLength);
    }
}

// The key of a tenant id: lowercase hex, so equality is the same under a
// case-insensitive collation, a binary one and ordinal .NET comparison.
internal static class TenantIdHashes
{
    public const int Length = 64;

    // Throws for text that is not valid Unicode, which would share a hash.
    private static readonly UTF8Encoding Strict = new(false, true);

    public static string Of(string tenantId) =>
        Convert.ToHexStringLower(SHA256.HashData(Strict.GetBytes(tenantId)));
}
