using System.Collections.Immutable;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>
/// How readers present a field, declared with
/// <see cref="AuditedRecordOptions{T}.Field"/>. Any hint writes the entry as
/// payload format 2.
/// </summary>
public sealed class AuditFieldHint
{
    private readonly Func<object, string>? _label;

    private AuditFieldHint(
        AuditValueFormat format,
        string? referenceType = null,
        Type? enumType = null,
        Func<object, string>? label = null
    )
    {
        Format = format;
        ReferenceType = referenceType;
        EnumType = enumType;
        _label = label;
    }

    public static AuditFieldHint Text { get; } = new(AuditValueFormat.Text);

    public static AuditFieldHint Number { get; } =
        new(AuditValueFormat.Number);

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Naming",
        "CA1720:Identifier contains type name",
        Justification = "The hint name is the public contract."
    )]
    public static AuditFieldHint Decimal { get; } =
        new(AuditValueFormat.Decimal);

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Naming",
        "CA1720:Identifier contains type name",
        Justification = "The hint name is the public contract."
    )]
    public static AuditFieldHint Boolean { get; } =
        new(AuditValueFormat.Boolean);

    public static AuditFieldHint Date { get; } = new(AuditValueFormat.Date);

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Naming",
        "CA1720:Identifier contains type name",
        Justification = "The hint name is the public contract."
    )]
    public static AuditFieldHint DateTime { get; } =
        new(AuditValueFormat.DateTime);

    internal AuditValueFormat Format { get; }

    internal string? ReferenceType { get; }

    internal Type? EnumType { get; }

    internal bool HasLabels => _label is not null;

    /// <summary>
    /// The value is an enum member. The label is the stable key stored beside
    /// the value (never translated text); renaming a label splits readers'
    /// history, so pin the label set with AuditModelSnapshot.Describe.
    /// </summary>
    public static AuditFieldHint Enum<TEnum>(Func<TEnum, string> label)
        where TEnum : struct, Enum
    {
        ArgumentNullException.ThrowIfNull(label);
        return new(
            AuditValueFormat.Enum,
            enumType: typeof(TEnum),
            label: value => label((TEnum)value)
        );
    }

    /// <summary>The value is the key of another record; entityType is that record's stable type name.</summary>
    public static AuditFieldHint Reference(string entityType)
    {
        if (
            string.IsNullOrWhiteSpace(entityType)
            || entityType.Length > 256
            || !AuditCanonicalWriter.IsValid(entityType)
        )
        {
            throw new ArgumentException(
                "Invalid stable entity type name.",
                nameof(entityType)
            );
        }
        return new(AuditValueFormat.Reference, referenceType: entityType);
    }

    // The label of a CLR value as the entity holds it; null for no value.
    internal string? Label(object? value) =>
        value is null || _label is null ? null : _label(value);

    /// <summary>Every defined member with its label, in member order; validated.</summary>
    internal ImmutableArray<(string Member, string Label)> Members()
    {
        if (EnumType is null || _label is null)
        {
            return [];
        }
        ImmutableArray<(string, string)>.Builder members =
            ImmutableArray.CreateBuilder<(string, string)>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (object value in System.Enum.GetValues(EnumType))
        {
            string label = _label(value);
            if (
                string.IsNullOrEmpty(label)
                || label.Length > AuditPayload.MaximumLabelLength
                || !AuditCanonicalWriter.IsValid(label)
                || !seen.Add(label)
            )
            {
                throw new InvalidOperationException(
                    $"The label of {EnumType.Name}.{value} is empty, longer than {AuditPayload.MaximumLabelLength}, invalid or used twice."
                );
            }
            members.Add((value.ToString()!, label));
        }
        return members.ToImmutable();
    }
}
