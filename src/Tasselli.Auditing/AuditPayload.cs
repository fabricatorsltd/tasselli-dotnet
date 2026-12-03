using System.Buffers;
using System.Collections.Immutable;
using System.Text.Json;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Auditing;

/// <summary>One changed field as stored. Old and New are null when absent (Created has no old value, Deleted no new one).</summary>
public sealed record AuditPayloadField(
    string Name,
    AuditFieldCapture Capture,
    JsonElement? Old,
    JsonElement? New
)
{
    /// <summary>A store-generated value: marked, value omitted.</summary>
    public bool StoreGenerated { get; init; }

    /// <summary>Presentation hint; any field with one makes the payload format 2.</summary>
    public AuditValueFormat? Format { get; init; }

    /// <summary>Enum format on a Plain field: stable member keys of the old and new value.</summary>
    public string? OldLabel { get; init; }

    public string? NewLabel { get; init; }

    /// <summary>Reference format: the stable entity type key the value points to.</summary>
    public string? ReferenceType { get; init; }

    public override string ToString() => "[audit payload field]";
}

/// <summary>
/// Payload format 1: a JSON array of fields sorted by ordinal name. Plain:
/// {"name","old","new"}; Protected: {"name","capture":"protected","old","new"}
/// with ciphertext strings; Excluded: {"name","capture":"excluded"} only;
/// store-generated: {"name","storeGenerated":true}. The default encoder
/// escapes every non-ASCII character, so the stored text is ASCII and
/// round-trips on every provider.
/// Payload format 2 is format 1 plus hints, written only when a field has one
/// (other entries stay format 1, byte for byte). A hinted field object holds
/// its members in this order: "name", "format", "ref", then the format 1
/// members, then "oldLabel" and "newLabel". "format" is one of text, number,
/// decimal, boolean, date, datetime, enum, reference. Labels exist on Plain
/// fields only: a label of a Protected or Excluded value could reveal it.
/// </summary>
public static class AuditPayload
{
    /// <summary>HasMaxLength counts UTF-16 code units.</summary>
    public const int MaximumLength = 262_144;

    /// <summary>Longest enum label an entry stores.</summary>
    public const int MaximumLabelLength = 128;

    // Frozen pre-rename format label: never change it.
    public const string ProtectionAuthority = "fabricators.audit";

    public static SecretProtectionScope FieldScope(
        string partition,
        string entityType,
        string name
    ) => new(ProtectionAuthority, ["field", partition, entityType, name]);

    /// <summary>The payload format the fields need: 2 when any field has a hint, else 1.</summary>
    public static int VersionOf(IEnumerable<AuditPayloadField> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        return fields.Any(field => field.Format is not null)
            ? AuditRecordContent.HintedPayloadVersion
            : AuditRecordContent.CurrentPayloadVersion;
    }

    /// <summary>Encrypts Protected values, drops Excluded ones and serializes.</summary>
    public static string Write(
        IEnumerable<AuditPayloadField> fields,
        ISecretProtector? protector,
        string partition,
        string entityType
    )
    {
        ArgumentNullException.ThrowIfNull(fields);
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartArray();
            foreach (
                AuditPayloadField field in fields.OrderBy(
                    item => item.Name,
                    StringComparer.Ordinal
                )
            )
            {
                AuditCanonicalWriter.RequireValid(field.Name);
                writer.WriteStartObject();
                writer.WriteString("name", field.Name);
                ValidateHint(field);
                if (field.Format is { } format)
                {
                    writer.WriteString("format", FormatName(format));
                    if (field.ReferenceType is { } reference)
                    {
                        writer.WriteString("ref", reference);
                    }
                }
                if (field.StoreGenerated)
                {
                    writer.WriteBoolean("storeGenerated", true);
                }
                else if (field.Capture == AuditFieldCapture.Excluded)
                {
                    writer.WriteString("capture", "excluded");
                }
                else if (field.Capture == AuditFieldCapture.Protected)
                {
                    if (
                        protector is null
                        && (HasValue(field.Old) || HasValue(field.New))
                    )
                    {
                        throw new InvalidOperationException(
                            "Protected audit fields need an ISecretProtector."
                        );
                    }
                    SecretProtectionScope scope = FieldScope(
                        partition,
                        entityType,
                        field.Name
                    );
                    writer.WriteString("capture", "protected");
                    WriteProtected(writer, "old", field.Old, protector, scope);
                    WriteProtected(writer, "new", field.New, protector, scope);
                }
                else
                {
                    WritePlain(writer, "old", field.Old);
                    WritePlain(writer, "new", field.New);
                    if (field.OldLabel is { } oldLabel)
                    {
                        writer.WriteString("oldLabel", oldLabel);
                    }
                    if (field.NewLabel is { } newLabel)
                    {
                        writer.WriteString("newLabel", newLabel);
                    }
                }
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
        string payload = System.Text.Encoding.UTF8.GetString(
            buffer.WrittenSpan
        );
        if (payload.Length > MaximumLength)
        {
            throw new AuditException(AuditErrorCodes.PayloadTooLarge);
        }
        return payload;
    }

    /// <summary>
    /// Decrypts the Protected values of a stored payload into
    /// {name: {"old", "new"}}; the stored payload is never changed.
    /// </summary>
    public static JsonElement Reveal(
        string payload,
        ISecretProtector protector,
        string partition,
        string entityType
    )
    {
        ArgumentNullException.ThrowIfNull(protector);
        using var document = JsonDocument.Parse(payload);
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (JsonElement field in document.RootElement.EnumerateArray())
            {
                if (
                    !field.TryGetProperty("capture", out JsonElement capture)
                    || capture.GetString() != "protected"
                )
                {
                    continue;
                }
                string name = field.GetProperty("name").GetString()!;
                SecretProtectionScope scope = FieldScope(
                    partition,
                    entityType,
                    name
                );
                writer.WritePropertyName(name);
                writer.WriteStartObject();
                foreach (string side in new[] { "old", "new" })
                {
                    if (
                        field.TryGetProperty(side, out JsonElement value)
                        && value.GetString() is { } cipher
                    )
                    {
                        writer.WritePropertyName(side);
                        writer.WriteRawValue(
                            protector.Unprotect(scope, cipher)
                        );
                    }
                }
                writer.WriteEndObject();
            }
            writer.WriteEndObject();
        }
        using var revealed = JsonDocument.Parse(buffer.WrittenMemory);
        return revealed.RootElement.Clone();
    }

    /// <summary>The frozen wire name of a format (text, number, decimal, boolean, date, datetime, enum, reference).</summary>
    public static string FormatName(AuditValueFormat format) =>
        format switch
        {
            AuditValueFormat.Text => "text",
            AuditValueFormat.Number => "number",
            AuditValueFormat.Decimal => "decimal",
            AuditValueFormat.Boolean => "boolean",
            AuditValueFormat.Date => "date",
            AuditValueFormat.DateTime => "datetime",
            AuditValueFormat.Enum => "enum",
            AuditValueFormat.Reference => "reference",
            _ => throw new AuditException(AuditErrorCodes.InvalidValue),
        };

    public static ImmutableArray<AuditPayloadField> FromChanges(
        IEnumerable<AuditFieldChange> changes
    ) =>
        [
            .. changes.Select(change => new AuditPayloadField(
                change.Name,
                change.Capture,
                change.OldValue,
                change.NewValue
            )
            {
                Format = change.Format,
                OldLabel = change.OldLabel,
                NewLabel = change.NewLabel,
                ReferenceType = change.ReferenceType,
            }),
        ];

    // A hint that cannot be written exactly as given is refused, not trimmed.
    private static void ValidateHint(AuditPayloadField field)
    {
        bool labels = field.OldLabel is not null || field.NewLabel is not null;
        if (
            labels
            && (
                field.Format != AuditValueFormat.Enum
                || field.Capture != AuditFieldCapture.Plain
                || field.StoreGenerated
                || !ValidLabel(field.OldLabel)
                || !ValidLabel(field.NewLabel)
            )
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        bool reference = field.Format == AuditValueFormat.Reference;
        if (
            reference != field.ReferenceType is not null
            || reference && !ValidReference(field.ReferenceType!)
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
    }

    private static bool ValidReference(string value) =>
        value.Length is > 0 and <= 256 && AuditCanonicalWriter.IsValid(value);

    private static bool ValidLabel(string? label) =>
        label is null
        || label.Length is > 0 and <= MaximumLabelLength
            && AuditCanonicalWriter.IsValid(label);

    private static void WritePlain(
        Utf8JsonWriter writer,
        string name,
        JsonElement? value
    )
    {
        if (value is { } present)
        {
            writer.WritePropertyName(name);
            present.WriteTo(writer);
        }
    }

    private static void WriteProtected(
        Utf8JsonWriter writer,
        string name,
        JsonElement? value,
        ISecretProtector? protector,
        SecretProtectionScope scope
    )
    {
        if (value is not { } present)
        {
            return;
        }

        // A null has nothing to hide and stays readable.
        if (present.ValueKind == JsonValueKind.Null)
        {
            writer.WriteNull(name);
            return;
        }
        writer.WriteString(
            name,
            protector!.Protect(scope, present.GetRawText())
        );
    }

    private static bool HasValue(JsonElement? value) =>
        value is { ValueKind: not JsonValueKind.Null };
}
