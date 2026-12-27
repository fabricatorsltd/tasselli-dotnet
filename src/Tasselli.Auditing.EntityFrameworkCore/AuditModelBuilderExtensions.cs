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
    private bool _withoutToken;
    private string _entityType = typeof(T).FullName ?? typeof(T).Name;

    public AuditedRecordOptions<T> ReasonRequired(
        AuditReasonRequirement requirement
    )
    {
        _reason = requirement;
        return this;
    }

    /// <summary>
    /// Encrypts the property's values with ISecretProtector, and those of
    /// everything an entry stores below it when it is an owned or complex
    /// type, a JSON column or an owned collection. Where Exclude covers the
    /// same field, Exclude wins. A property that covers no stored field is
    /// refused when the model is checked.
    /// </summary>
    public AuditedRecordOptions<T> Protect(
        Expression<Func<T, object?>> property
    ) => Rule(property, AuditFieldCapture.Protected);

    /// <summary>
    /// Records only that the property changed, never its values; it reaches
    /// what is below the property as Protect does.
    /// </summary>
    public AuditedRecordOptions<T> Exclude(
        Expression<Func<T, object?>> property
    ) => Rule(property, AuditFieldCapture.Excluded);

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

    /// <summary>
    /// Accepts this record without a concurrency token under
    /// AuditDisconnectedUpdates.Reload. A concurrent change is then not
    /// noticed: the save overwrites it, and when it falls between the read of
    /// the old values and the save, the entry holds an old value that is not
    /// the one overwritten. Add a token instead where you can; a record that
    /// has one keeps its check.
    /// </summary>
    public AuditedRecordOptions<T> ReloadWithoutConcurrencyToken()
    {
        _withoutToken = true;
        return this;
    }

    internal AuditedRecordSettings Build() =>
        new(
            _entityType,
            _reason,
            AuditedRecordSettings.Ordered(
                _captures.Select(item => new AuditCaptureRule(
                    item.Key,
                    item.Value
                ))
            ),
            _fields.ToImmutableDictionary(),
            _withoutToken
        );

    private AuditedRecordOptions<T> Rule(
        Expression<Func<T, object?>> property,
        AuditFieldCapture capture
    )
    {
        string path = Path(property);
        if (capture > _captures.GetValueOrDefault(path))
        {
            _captures[path] = capture;
        }
        return this;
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

// Protect or Exclude of a property path, which holds for the property and for
// everything stored below it.
internal sealed record AuditCaptureRule(string Path, AuditFieldCapture Capture)
{
    // Below the path a stored name goes on with a member (Home.City) or with
    // the key of an element (Lines[7].Sku). A path never names an element, so
    // it matches before the first bracket, whatever text the key holds.
    public bool Covers(string name) =>
        name.StartsWith(Path, StringComparison.Ordinal)
        && (name.Length == Path.Length || name[Path.Length] is '.' or '[');
}

internal sealed record AuditedRecordSettings(
    string EntityType,
    AuditReasonRequirement Reason,
    ImmutableArray<AuditCaptureRule> Rules,
    ImmutableDictionary<string, AuditFieldDeclaration> Fields,
    bool WithoutToken
)
{
    /// <summary>Strictest first, so the first rule that covers a name decides.</summary>
    public static ImmutableArray<AuditCaptureRule> Ordered(
        IEnumerable<AuditCaptureRule> rules
    ) => [.. rules.Distinct().OrderByDescending(rule => rule.Capture)];

    public AuditFieldCapture Capture(string name)
    {
        foreach (AuditCaptureRule rule in Rules)
        {
            if (rule.Covers(name))
            {
                return rule.Capture;
            }
        }
        return AuditFieldCapture.Plain;
    }

    public AuditFieldDeclaration? Declaration(string path) =>
        Fields.GetValueOrDefault(path);

    // A label of a Protected or Excluded value could reveal it.
    public void CheckLabels(IEntityType type)
    {
        foreach ((string path, AuditFieldDeclaration field) in Fields)
        {
            if (
                field.Hint is { HasLabels: true }
                && Capture(path) != AuditFieldCapture.Plain
            )
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()}: the field {path} is Protected or Excluded, and only a Plain field can carry enum labels; remove the rule or the labels."
                );
            }
        }
    }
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

    /// <summary>
    /// The strictest capture the types stored under this name set for a
    /// field, given by its path or its declared key, and for every field
    /// below it: a change named after an object holds the whole object.
    /// </summary>
    public AuditFieldCapture Capture(string entityType, string field)
    {
        AuditFieldCapture capture = AuditFieldCapture.Plain;
        var whole = new AuditCaptureRule(field, capture);
        foreach (AuditedRecordSettings settings in _types.Values)
        {
            if (settings.EntityType != entityType || settings.Rules.IsEmpty)
            {
                continue;
            }
            capture = Stricter(capture, settings.Capture(field));
            foreach (AuditCaptureRule rule in settings.Rules)
            {
                if (whole.Covers(rule.Path))
                {
                    capture = Stricter(capture, rule.Capture);
                }
            }
            foreach (
                (string path, AuditFieldDeclaration item) in settings.Fields
            )
            {
                if (whole.Covers(item.Key))
                {
                    capture = Stricter(capture, settings.Capture(path));
                }
            }
        }
        return capture;
    }

    public static AuditModel For(IModel model, AuditTrailOptions options) =>
        For(model, options.DisconnectedUpdates);

    public static AuditModel For(IModel model, AuditDisconnectedUpdates mode) =>
        Cache
            .GetValue(model, _ => new())
            .GetOrAdd(mode, key => Build(model, key));

    internal static IEnumerable<IEntityType> Family(IEntityType type) =>
        [type, .. type.GetDerivedTypes()];

    private static AuditFieldCapture Stricter(
        AuditFieldCapture left,
        AuditFieldCapture right
    ) => left > right ? left : right;

    // [AuditedRecord] and IsAuditedRecord must agree, and Reload needs a
    // concurrency token so that a row changed between the read and the save
    // fails the save, unless the record gives that up.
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
            string? tenant = TenantColumn(type);
            if (
                mode == AuditDisconnectedUpdates.Reload
                && !settings.WithoutToken
                && !type.GetProperties()
                    .Any(property =>
                        property.IsConcurrencyToken && property.Name != tenant
                    )
            )
            {
                string besides = tenant is null
                    ? ""
                    : " besides its tenant column, which never changes,";
                throw new InvalidOperationException(
                    $"{type.DisplayName()} needs a concurrency token{besides} for DisconnectedUpdates.Reload; add one, use Refuse, or accept unnoticed changes with ReloadWithoutConcurrencyToken."
                );
            }
            CheckRules(type, settings);
            settings.CheckLabels(type);
            CheckFields(type, settings);
            types[type] = settings;
        }
        // Settings of its own do not lift the rules of an audited base type:
        // a value it protects stays protected on the derived rows.
        foreach (
            (
                IEntityType type,
                AuditedRecordSettings settings
            ) in types.ToArray()
        )
        {
            AuditCaptureRule[] above =
            [
                .. type.GetAllBaseTypes()
                    .Select(AuditModelBuilderExtensions.Settings)
                    .OfType<AuditedRecordSettings>()
                    .SelectMany(item => item.Rules),
            ];
            if (above.Length > 0)
            {
                AuditedRecordSettings merged = settings with
                {
                    Rules = AuditedRecordSettings.Ordered(
                        settings.Rules.Concat(above)
                    ),
                };
                merged.CheckLabels(type);
                types[type] = merged;
            }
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

    // A rule must cover a stored field, and nothing it covers may be stored
    // as plain text elsewhere in the entry: the record's key is the entity
    // key, and the key of an element is part of its fields' names. A number
    // or a Guid may, because it says nothing.
    private static void CheckRules(
        IEntityType type,
        AuditedRecordSettings settings
    )
    {
        if (settings.Rules.IsEmpty)
        {
            return;
        }
        List<(string Path, Type Clr)> paths = AuditModelSnapshot.Paths(type);
        List<(string Path, IProperty Key)> elements =
            AuditModelSnapshot.ElementKeys(type);
        foreach (AuditCaptureRule rule in settings.Rules)
        {
            if (!paths.Exists(item => rule.Covers(item.Path)))
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()}: Protect or Exclude of {rule.Path} covers no field an entry stores; name a mapped property that holds a value, or remove the rule."
                );
            }
            if (
                type.FindPrimaryKey()
                    ?.Properties.Any(key =>
                        rule.Covers(key.Name) && !IsSurrogate(key)
                    ) == true
            )
            {
                throw new InvalidOperationException(
                    $"{type.DisplayName()}: {rule.Path} is part of the key, which every entry stores as plain text; it cannot be Protected or Excluded. Remove the rule, or give the record a number or a Guid as its key."
                );
            }
            foreach ((string path, IProperty key) in elements)
            {
                if (rule.Covers(path) && !IsSurrogate(key))
                {
                    throw new InvalidOperationException(
                        $"{type.DisplayName()}: the elements of {path} are stored under their key {key.Name} as plain text; give them a number or a Guid as their key to Protect or Exclude {rule.Path}."
                    );
                }
            }
        }
    }

    // A key that only identifies: a number or a Guid, a type of the host that
    // is stored as one, or a key no property holds. An enum, a text or a date
    // is a value, also when a number stores it. That the database can generate
    // a key does not matter: the host may assign it all the same.
    private static bool IsSurrogate(IProperty key)
    {
        Type type = Nullable.GetUnderlyingType(key.ClrType) ?? key.ClrType;
        return key.IsShadowProperty()
            || Identifies(type)
            || !type.IsEnum
                && type.Assembly != typeof(object).Assembly
                && key.GetTypeMapping().Converter is { } converter
                && Identifies(
                    Nullable.GetUnderlyingType(converter.ProviderClrType)
                        ?? converter.ProviderClrType
                );
    }

    private static bool Identifies(Type type) =>
        type == typeof(Guid)
        || !type.IsEnum
            && Type.GetTypeCode(type)
                is >= TypeCode.SByte
                    and <= TypeCode.Decimal;

    // IsTenantOwned makes the tenant column a token, but it never changes, so
    // it does not show that the row did. By name: this package does not
    // reference the one of the rows.
    private static string? TenantColumn(IEntityType type) =>
        type.GetRootType().FindAnnotation("Tasselli:TenantOwned")?.Value
        as string;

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
