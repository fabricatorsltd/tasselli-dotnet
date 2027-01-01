using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Push.EntityFrameworkCore;

/// <summary>
/// A phone or a browser that can be pushed to. The table of the host that says who the phone
/// is uses the same id, with a foreign key to this one that cascades.
/// </summary>
public sealed class PushPhoneRecord
{
    /// <summary>Random and unguessable.</summary>
    public required string Id { get; init; }

    /// <summary>The name of the app in PushOptions.Apps.</summary>
    public required string App { get; init; }

    /// <summary>Who takes the push.</summary>
    public required PushPlatform Platform { get; init; }

    /// <summary>What the sealed target is.</summary>
    public required PushTargetKind TargetKind { get; init; }

    /// <summary>Set for Apple only.</summary>
    public ApplePushEnvironment? Environment { get; init; }

    /// <summary>The target, sealed and bound to the id.</summary>
    public required byte[] SealedTarget { get; init; }

    /// <summary>The day of the last use, in UTC.</summary>
    public required DateOnly LastUsedOn { get; init; }

    /// <summary>When the push service said the app is gone, as UTC ticks.</summary>
    public long? DeadSinceUtcTicks { get; init; }
}

/// <summary>A handle of a phone. Only the hash of the handle is kept.</summary>
public sealed class PushHandleRecord
{
    /// <summary>SHA-256 of the handle.</summary>
    public required byte[] Hash { get; init; }

    /// <summary>The phone.</summary>
    public required string PhoneId { get; init; }

    /// <summary>Names the handle to its phone; unique for the phone.</summary>
    public required string Tag { get; init; }
}

/// <summary>Maps the tables of the phones. Generate the migration with EF tooling.</summary>
public static class PushPhoneModelBuilderExtensions
{
    /// <summary>Maps push_phones and push_handles.</summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliPushPhones(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new PushPhoneConfiguration(schema))
            .ApplyConfiguration(new PushHandleConfiguration(schema));
    }
}

internal sealed class PushPhoneConfiguration(string? schema = null)
    : IEntityTypeConfiguration<PushPhoneRecord>
{
    public const int IdLength = 43;
    public const int AppLength = 128;

    public void Configure(EntityTypeBuilder<PushPhoneRecord> builder)
    {
        builder.ToTable("push_phones", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).HasMaxLength(IdLength);
        builder.Property(row => row.App).IsRequired().HasMaxLength(AppLength);
        builder.Property(row => row.SealedTarget).HasMaxLength(8000);
        builder.HasIndex(row => row.LastUsedOn);
        builder.HasIndex(row => row.DeadSinceUtcTicks);
    }
}

internal sealed class PushHandleConfiguration(string? schema = null)
    : IEntityTypeConfiguration<PushHandleRecord>
{
    public void Configure(EntityTypeBuilder<PushHandleRecord> builder)
    {
        builder.ToTable("push_handles", schema);
        builder.HasKey(row => row.Hash);
        builder.Property(row => row.Hash).HasMaxLength(32);
        builder
            .Property(row => row.PhoneId)
            .HasMaxLength(PushPhoneConfiguration.IdLength);
        builder
            .Property(row => row.Tag)
            .HasMaxLength(PushPhoneConfiguration.IdLength);
        builder.HasIndex(row => new { row.PhoneId, row.Tag }).IsUnique();
        builder
            .HasOne<PushPhoneRecord>()
            .WithMany()
            .HasForeignKey(row => row.PhoneId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
