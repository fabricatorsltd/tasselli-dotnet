using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// One row of authentication_network_zones: a tenant zone (kind zone), a
/// tenant deny zone (kind deny) or a runtime source block (kind block, empty
/// tenant id, bare block id). Empty strings stand for "none", so the key
/// needs no filter. The key is (AuthorityHash, TenantId, Kind, ZoneId).
/// </summary>
public sealed class NetworkZoneRecord
{
    public string AuthorityHash { get; set; } = "";

    /// <summary>Empty for a runtime block.</summary>
    public string TenantId { get; set; } = "";

    /// <summary>zone, deny or block.</summary>
    public string Kind { get; set; } = "";

    public string ZoneId { get; set; } = "";

    public string DisplayName { get; set; } = "";

    public string Networks { get; set; } = "[]";

    public string Reason { get; set; } = "";

    /// <summary>The account key of the actor who wrote a block; null for a zone, and for a block whose author was erased.</summary>
    public string? AuthorKey { get; set; }

    public long? ExpiresUtcTicks { get; set; }
    public bool Permanent { get; set; }
    public long Version { get; set; }
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[network zone record]";
}

/// <summary>
/// One row of authentication_access_rules: a tenant rule (kind rule) or a
/// reserved row whose id contains a colon, which a rule id cannot: the
/// country lists (:countries), the last audited zone source hash
/// (:source-hash) and the write claims (:lock of a tenant, :blocks of the
/// runtime blocks). The key is (AuthorityHash, TenantId, RuleId).
/// </summary>
public sealed class AccessRuleRecord
{
    public string AuthorityHash { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string RuleId { get; set; } = "";

    /// <summary>rule, countries, source-hash or lock.</summary>
    public string Kind { get; set; } = "";

    /// <summary>The rule, the country lists or {"hash": ...} as JSON; empty for a claim.</summary>
    public string RuleJson { get; set; } = "";
    public long Version { get; set; }
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[access rule record]";
}

/// <summary>Maps authentication_network_zones.</summary>
public sealed class NetworkZoneConfiguration(string? schema = null)
    : IEntityTypeConfiguration<NetworkZoneRecord>
{
    public void Configure(EntityTypeBuilder<NetworkZoneRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_network_zones", schema);
        builder.HasKey(row => new
        {
            row.AuthorityHash,
            row.TenantId,
            row.Kind,
            row.ZoneId,
        });
        builder
            .Property(row => row.AuthorityHash)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.TenantId).IsRequired().HasMaxLength(128);
        builder.Property(row => row.Kind).IsRequired().HasMaxLength(16);
        builder.Property(row => row.ZoneId).IsRequired().HasMaxLength(64);
        builder.Property(row => row.DisplayName).IsRequired().HasMaxLength(80);
        builder.Property(row => row.Networks).IsRequired().HasMaxLength(8192);
        builder.Property(row => row.Reason).IsRequired().HasMaxLength(200);
        builder.Property(row => row.AuthorKey).HasMaxLength(64);
        builder.Property(row => row.Version).IsConcurrencyToken();
    }
}

/// <summary>Maps authentication_access_rules.</summary>
public sealed class AccessRuleConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AccessRuleRecord>
{
    public void Configure(EntityTypeBuilder<AccessRuleRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_access_rules", schema);
        builder.HasKey(row => new
        {
            row.AuthorityHash,
            row.TenantId,
            row.RuleId,
        });
        builder
            .Property(row => row.AuthorityHash)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.TenantId).IsRequired().HasMaxLength(128);
        builder.Property(row => row.RuleId).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Kind).IsRequired().HasMaxLength(16);
        builder.Property(row => row.RuleJson).IsRequired().HasMaxLength(16384);
        builder.Property(row => row.Version).IsConcurrencyToken();
    }
}

internal static class AccessRowKinds
{
    internal const string Zone = "zone";
    internal const string Deny = "deny";
    internal const string Block = "block";
    internal const string Rule = "rule";
    internal const string Countries = "countries";
    internal const string Settings = "settings";
    internal const string SourceHash = "source-hash";
    internal const string Lock = "lock";

    internal const string CountriesId = ":countries";
    internal const string SettingsId = ":settings";
    internal const string SourceHashId = ":source-hash";
    internal const string TenantLockId = ":lock";
    internal const string BlocksLockId = ":blocks";
}
