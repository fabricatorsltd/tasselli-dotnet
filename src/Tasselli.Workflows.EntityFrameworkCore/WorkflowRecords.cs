using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Notifications;

namespace Tasselli.Workflows.EntityFrameworkCore;

/// <summary>Maps the workflow tables and the state of an entity. Generate the migration with EF tooling.</summary>
public static class WorkflowModelBuilderExtensions
{
    /// <summary>
    /// Maps workflows and workflow_versions under one schema, in every
    /// database that holds entities with a workflow.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliWorkflows(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new WorkflowConfiguration(schema))
            .ApplyConfiguration(new WorkflowVersionConfiguration(schema));
    }

    /// <summary>
    /// Makes a text property the state of a workflow: required, at most 64
    /// characters and a concurrency token, so that of two moves at the same
    /// time one fails. Every other save of the entity can then meet
    /// DbUpdateConcurrencyException.
    /// </summary>
    /// <typeparam name="TEntity">The entity.</typeparam>
    /// <param name="entity">The entity.</param>
    /// <param name="state">The property that State names in the kind.</param>
    /// <returns>The builder of the entity.</returns>
    public static EntityTypeBuilder<TEntity> HasWorkflowState<TEntity>(
        this EntityTypeBuilder<TEntity> entity,
        Expression<Func<TEntity, string>> state
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(entity);
        ArgumentNullException.ThrowIfNull(state);
        entity
            .Property(state)
            .IsRequired()
            .HasMaxLength(WorkflowLimits.MaximumKeyLength)
            .IsConcurrencyToken();
        return entity;
    }
}

internal sealed class WorkflowRecord
{
    public Guid Id { get; set; }

    // Of scope, kind and variant. The unique key and the read of a move use it instead of the three columns, so keys
    // that differ only in case are two keys on every database, whatever the column collation.
    public string KeyHash { get; set; } = "";
    public string Scope { get; set; } = "";
    public string Kind { get; set; } = "";

    // Empty for the workflow of all the others.
    public string Variant { get; set; } = "";

    // The number of the version in force; 0 before the first one.
    public int Version { get; set; }

    // The draft as JSON, and its revision, which every write of it raises.
    public string? Draft { get; set; }
    public int Revision { get; set; }

    public static string Hash(string scope, string kind, string variant) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(scope + "\n" + kind + "\n" + variant)
            )
        );

    public override string ToString() => "[workflow record]";
}

// Never changed. The id is random, and tells apart two versions with one number, as after a restore.
internal sealed class WorkflowVersionRecord
{
    public Guid Id { get; set; }
    public Guid WorkflowId { get; set; }
    public int Number { get; set; }
    public string Definition { get; set; } = "";
    public long PublishedUtcTicks { get; set; }

    public override string ToString() => "[workflow version record]";
}

internal sealed class WorkflowConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WorkflowRecord>
{
    public void Configure(EntityTypeBuilder<WorkflowRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("workflows", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.KeyHash)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.Scope)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        builder
            .Property(row => row.Kind)
            .IsRequired()
            .HasMaxLength(WorkflowLimits.MaximumKeyLength);
        builder
            .Property(row => row.Variant)
            .IsRequired()
            .HasMaxLength(WorkflowLimits.MaximumKeyLength);
        builder.HasIndex(row => row.KeyHash).IsUnique();
        builder.HasIndex(row => new { row.Scope, row.Kind });
    }
}

internal sealed class WorkflowVersionConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WorkflowVersionRecord>
{
    public void Configure(EntityTypeBuilder<WorkflowVersionRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("workflow_versions", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Definition).IsRequired();
        builder.HasIndex(row => new { row.WorkflowId, row.Number }).IsUnique();
    }
}
