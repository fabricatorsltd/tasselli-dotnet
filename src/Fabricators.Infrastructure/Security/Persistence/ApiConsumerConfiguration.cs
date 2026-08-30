using System.Text.Json;
using Fabricators.Application.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Fabricators.Infrastructure.Security.Persistence;

/// <summary>
/// Consumer-owned EF configuration. Apply it from the product DbContext so the
/// product owns the resulting migration chain.
/// </summary>
public sealed class ApiConsumerConfiguration(string schema = "security")
    : IEntityTypeConfiguration<ApiConsumer>
{
    public void Configure(EntityTypeBuilder<ApiConsumer> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.HasAnnotation("Relational:TableName", "ApiConsumers");
        builder.HasAnnotation("Relational:Schema", schema);
        builder.HasKey(static consumer => consumer.Id);
        builder.Property(static consumer => consumer.Id).HasMaxLength(128);
        builder.Property(static consumer => consumer.Name).HasMaxLength(200).IsRequired();
        builder.Property(static consumer => consumer.Enabled).IsRequired();

        ValueConverter<IReadOnlyList<string>, string> converter = new(
            static scopes => SerializeScopes(scopes),
            static value => DeserializeScopes(value));
        ValueComparer<IReadOnlyList<string>> comparer = new(
            static (left, right) => left != null && right != null && left.SequenceEqual(right),
            static scopes => scopes.Aggregate(0, static (hash, scope) => HashCode.Combine(hash, scope)),
            static scopes => scopes.ToArray());

        builder.Property(static consumer => consumer.Scopes)
            .HasConversion(converter)
            .Metadata.SetValueComparer(comparer);
        builder.Property(static consumer => consumer.Scopes)
            .HasMaxLength(2048)
            .IsRequired();
    }

    private static string SerializeScopes(IReadOnlyList<string> scopes) =>
        JsonSerializer.Serialize(scopes);

    private static string[] DeserializeScopes(string value) =>
        JsonSerializer.Deserialize<string[]>(value) ?? [];
}
