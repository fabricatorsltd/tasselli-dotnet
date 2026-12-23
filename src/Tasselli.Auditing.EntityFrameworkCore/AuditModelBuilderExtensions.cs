using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Linq.Expressions;
using System.Reflection;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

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
    private readonly Dictionary<string, AuditFieldDeclaration> _fields = new(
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
            || stableName == AuditCaptureSwitches.EntityType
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

    /// <summary>
    /// Names a field with a stable key (lowercase letters, digits, '.', '_'
    /// and '-', at most 128) and optionally a presentation hint. Without it
    /// the field is stored under its property path. Adopting a key on a field
    /// that already has entries changes its name from the path to the key and
    /// splits its history.
    /// </summary>
    public AuditedRecordOptions<T> Field(
        Expression<Func<T, object?>> property,
        string key,
        AuditFieldHint? hint = null
    )
    {
        string path = Path(property);
        if (!AuditFieldKeys.IsValid(key))
        {
            throw new ArgumentException(
                "A field key uses a-z, 0-9, '.', '_' and '-', at most 128.",
                nameof(key)
            );
        }
        if (_fields.ContainsKey(path))
        {
            throw new InvalidOperationException(
                $"The field {path} is already declared."
            );
        }
        if (_fields.Values.Any(field => field.Key == key))
        {
            throw new InvalidOperationException(
                $"The field key {key} is used twice."
            );
        }
        _fields[path] = new AuditFieldDeclaration(key, hint);
        return this;
    }

    internal AuditedRecordSettings Build()
    {
        // A label of a Protected or Excluded value could reveal it.
        foreach ((string path, AuditFieldDeclaration field) in _fields)
        {
            if (
                field.Hint is { HasLabels: true }
                && _captures.GetValueOrDefault(path, AuditFieldCapture.Plain)
                    != AuditFieldCapture.Plain
            )
            {
                throw new InvalidOperationException(
                    $"The field {path} is Protected or Excluded: only a Plain field can carry enum labels."
                );
            }
        }
        return new(
            _entityType,
            _reason,
            _captures.ToImmutableDictionary(),
            _fields.ToImmutableDictionary()
        );
    }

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
    internal const string Annotation = "Tasselli:AuditedRecord";

    // EF writes annotations into migration snapshots and compiled models as C#
    // literals, and an enum label is a delegate. The annotation is a string,
    // and the settings hang on that string instance, which EF carries by
    // reference from the builder to the model.
    private static readonly ConditionalWeakTable<
        string,
        AuditedRecordSettings
    > Configured = [];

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
        // A new instance per call: a literal would be shared by every type.
        string marker = new("configured".AsSpan());
        Configured.Add(marker, options.Build());
        // EF keeps the old value when the new one is equal; the last call wins.
        builder.Metadata.RemoveAnnotation(Annotation);
        builder.HasAnnotation(Annotation, marker);
        return builder;
    }

    /// <summary>Null when the type is not configured; throws when a generated model lost the settings.</summary>
    internal static AuditedRecordSettings? Settings(IEntityType type)
    {
        if (type.FindAnnotation(Annotation) is not { } annotation)
        {
            return null;
        }
        return
            annotation.Value is string marker
            && Configured.TryGetValue(
                marker,
                out AuditedRecordSettings? settings
            )
            ? settings
            : throw new InvalidOperationException(
                $"{type.DisplayName()} has no audit settings in this model: a compiled model cannot hold them. Remove UseModel and the compiled model so that OnModelCreating runs."
            );
    }
}

internal static class AuditFieldKeys
{
    public const int MaximumLength = 128;

    public static bool IsValid(string? key) =>
        key is { Length: > 0 and <= MaximumLength }
        && key.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '_' or '-'
        );
}

internal sealed record AuditFieldDeclaration(string Key, AuditFieldHint? Hint);

internal sealed record AuditedRecordSettings(
    string EntityType,
    AuditReasonRequirement Reason,
    ImmutableDictionary<string, AuditFieldCapture> Captures,
    ImmutableDictionary<string, AuditFieldDeclaration> Fields
)
{
    public AuditFieldCapture Capture(string path) =>
        Captures.GetValueOrDefault(path, AuditFieldCapture.Plain);

    public AuditFieldDeclaration? Declaration(string path) =>
        Fields.GetValueOrDefault(path);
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

    public IEnumerable<
        KeyValuePair<IEntityType, AuditedRecordSettings>
    > Types => _types;

    private AuditModel(Dictionary<IEntityType, AuditedRecordSettings> types)
    {
        _types = types;
    }

    public AuditedRecordSettings? Settings(IEntityType type) =>
        _types.GetValueOrDefault(type);

    public static AuditModel For(IModel model, AuditTrailOptions options) =>
        For(model, options.DisconnectedUpdates);

    public static AuditModel For(IModel model, AuditDisconnectedUpdates mode) =>
        Cache
            .GetValue(model, _ => new())
            .GetOrAdd(mode, key => Build(model, key));

    internal static IEnumerable<IEntityType> Family(IEntityType type) =>
        [type, .. type.GetDerivedTypes()];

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
            if (AuditModelBuilderExtensions.Settings(type) is not { } settings)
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
            CheckFields(type, settings);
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

    // Declared fields must name mapped scalar or complex properties, an enum
    // hint must match its property, and a key must not equal the stored name
    // of another field (a default path), or two fields would share a name.
    private static void CheckFields(
        IEntityType type,
        AuditedRecordSettings settings
    )
    {
        if (settings.Fields.IsEmpty)
        {
            return;
        }
        var mapped = new Dictionary<string, Type>(StringComparer.Ordinal);
        var paths = new HashSet<string>(StringComparer.Ordinal);
        foreach ((string path, Type clr) in AuditModelSnapshot.Paths(type))
        {
            paths.Add(path);
            if (!path.Contains('['))
            {
                mapped.TryAdd(path, clr);
            }
        }
        foreach ((string path, AuditFieldDeclaration field) in settings.Fields)
        {
            if (!mapped.TryGetValue(path, out Type? clr))
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()}: the field {path} is not a mapped scalar or complex property."
                );
            }
            if (
                field.Key != path
                && paths.Contains(field.Key)
                && !settings.Fields.ContainsKey(field.Key)
            )
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()}: the field key {field.Key} is also the stored name of another field."
                );
            }
            if (field.Hint is { EnumType: { } enumType } hint)
            {
                if ((Nullable.GetUnderlyingType(clr) ?? clr) != enumType)
                {
                    throw new InvalidOperationException(
                        $"{type.DisplayName()}: the field {path} is not of enum type {enumType.Name}."
                    );
                }
                _ = hint.Members();
            }
        }
    }
}
