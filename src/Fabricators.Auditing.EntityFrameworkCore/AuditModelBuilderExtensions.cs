using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Linq.Expressions;
using System.Reflection;
using System.Runtime.CompilerServices;
using Fabricators.Application.Auditing;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fabricators.Auditing.EntityFrameworkCore;

public enum AuditReasonRequirement
{
    None = 0,
    OnModifyAndDelete = 1,
    Always = 2,
}

/// <summary>Per-record capture settings; property paths are dotted (Address.City).</summary>
public sealed class AuditedRecordOptions<T>
    where T : class
{
    private readonly Dictionary<string, AuditFieldCapture> _captures = new(
        StringComparer.Ordinal
    );
    private AuditReasonRequirement _reason;
    private string _entityType = typeof(T).FullName ?? typeof(T).Name;

    public AuditedRecordOptions<T> ReasonRequired(
        AuditReasonRequirement requirement
    )
    {
        _reason = requirement;
        return this;
    }

    public AuditedRecordOptions<T> Protect(
        Expression<Func<T, object?>> property
    )
    {
        _captures[Path(property)] = AuditFieldCapture.Protected;
        return this;
    }

    public AuditedRecordOptions<T> Exclude(
        Expression<Func<T, object?>> property
    )
    {
        _captures[Path(property)] = AuditFieldCapture.Excluded;
        return this;
    }

    /// <summary>Default: the CLR full name. Set it: a rename otherwise splits the record's history.</summary>
    public AuditedRecordOptions<T> EntityType(string stableName)
    {
        if (
            string.IsNullOrWhiteSpace(stableName)
            || stableName.Length > 256
            || !AuditCanonicalWriter.IsValid(stableName)
        )
        {
            throw new ArgumentException(
                "Invalid stable entity type name.",
                nameof(stableName)
            );
        }
        _entityType = stableName;
        return this;
    }

    internal AuditedRecordSettings Build() =>
        new(_entityType, _reason, _captures.ToImmutableDictionary());

    private static string Path(Expression<Func<T, object?>> property)
    {
        ArgumentNullException.ThrowIfNull(property);
        Expression body = property.Body;
        while (
            body is UnaryExpression { NodeType: ExpressionType.Convert } unary
        )
        {
            body = unary.Operand;
        }
        var names = new Stack<string>();
        while (body is MemberExpression member)
        {
            names.Push(member.Member.Name);
            body = member.Expression!;
        }
        if (body is not ParameterExpression || names.Count == 0)
        {
            throw new ArgumentException(
                "Use a property path such as x => x.Address.City.",
                nameof(property)
            );
        }
        return string.Join('.', names);
    }
}

public static class AuditModelBuilderExtensions
{
    internal const string Annotation = "Fabricators:AuditedRecord";

    /// <summary>
    /// Marks an entity as an electronic record. Keys must be known before
    /// SaveChanges, or the save must run in an explicit transaction.
    /// </summary>
    public static EntityTypeBuilder<T> IsAuditedRecord<T>(
        this EntityTypeBuilder<T> builder,
        Action<AuditedRecordOptions<T>>? configure = null
    )
        where T : class
    {
        ArgumentNullException.ThrowIfNull(builder);
        var options = new AuditedRecordOptions<T>();
        configure?.Invoke(options);
        builder.HasAnnotation(Annotation, options.Build());
        return builder;
    }
}

internal sealed record AuditedRecordSettings(
    string EntityType,
    AuditReasonRequirement Reason,
    ImmutableDictionary<string, AuditFieldCapture> Captures
)
{
    public AuditFieldCapture Capture(string path) =>
        Captures.GetValueOrDefault(path, AuditFieldCapture.Plain);
}

/// <summary>The audited types of one finalized model, checked once.</summary>
internal sealed class AuditModel
{
    private static readonly ConditionalWeakTable<
        IModel,
        ConcurrentDictionary<AuditDisconnectedUpdates, AuditModel>
    > Cache = [];

    private readonly Dictionary<IEntityType, AuditedRecordSettings> _types;

    public bool HasAuditedTypes => _types.Count > 0;

    private AuditModel(Dictionary<IEntityType, AuditedRecordSettings> types)
    {
        _types = types;
    }

    public AuditedRecordSettings? Settings(IEntityType type) =>
        _types.GetValueOrDefault(type);

    public static AuditModel For(IModel model, AuditTrailOptions options) =>
        Cache
            .GetValue(model, _ => new())
            .GetOrAdd(options.DisconnectedUpdates, mode => Build(model, mode));

    // [AuditedRecord] and IsAuditedRecord must agree, and Reload needs a
    // concurrency token so that a row changed between the read and the save
    // fails the save.
    private static AuditModel Build(IModel model, AuditDisconnectedUpdates mode)
    {
        var types = new Dictionary<IEntityType, AuditedRecordSettings>();
        foreach (IEntityType type in model.GetEntityTypes())
        {
            bool marked =
                !type.HasSharedClrType
                && type.ClrType.GetCustomAttribute<AuditedRecordAttribute>()
                    is not null;
            if (
                type.FindAnnotation(
                    AuditModelBuilderExtensions.Annotation
                )?.Value
                is not AuditedRecordSettings settings
            )
            {
                if (marked && !type.IsOwned())
                {
                    throw new InvalidOperationException(
                        $"{type.DisplayName()} has [AuditedRecord] but is not configured with IsAuditedRecord."
                    );
                }
                continue;
            }
            if (!marked)
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()} is configured with IsAuditedRecord but lacks [AuditedRecord]."
                );
            }
            if (type.IsOwned())
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()} is owned; audit its owner instead."
                );
            }
            if (
                mode == AuditDisconnectedUpdates.Reload
                && !type.GetProperties()
                    .Any(property => property.IsConcurrencyToken)
            )
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()} needs a concurrency token for DisconnectedUpdates.Reload; add one or use Refuse."
                );
            }
            types[type] = settings;
        }
        // EF annotations are not inherited: a derived type (TPH, TPT, TPC)
        // of an audited record is audited with its nearest audited base's
        // settings unless it is configured itself.
        foreach (IEntityType type in model.GetEntityTypes())
        {
            if (types.ContainsKey(type))
            {
                continue;
            }
            for (
                IEntityType? ancestor = type.BaseType;
                ancestor is not null;
                ancestor = ancestor.BaseType
            )
            {
                if (
                    types.TryGetValue(
                        ancestor,
                        out AuditedRecordSettings? inherited
                    )
                )
                {
                    types[type] = inherited;
                    break;
                }
            }
        }
        return new AuditModel(types);
    }
}
