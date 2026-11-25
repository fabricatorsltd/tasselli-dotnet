using System.Buffers;
using System.Collections.Immutable;
using System.Text.Json;
using Fabricators.Application.Auditing;
using Fabricators.Application.Security.Secrets;

namespace Fabricators.Auditing;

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

    public override string ToString() => "[audit payload field]";
}

/// <summary>
/// Payload format 1: a JSON array of fields sorted by ordinal name. Plain:
/// {"name","old","new"}; Protected: {"name","capture":"protected","old","new"}
/// with ciphertext strings; Excluded: {"name","capture":"excluded"} only;
/// store-generated: {"name","storeGenerated":true}. The default encoder
/// escapes every non-ASCII character, so the stored text is ASCII and
/// round-trips on every provider.
/// </summary>
public static class AuditPayload
{
    /// <summary>HasMaxLength counts UTF-16 code units.</summary>
    public const int MaximumLength = 262_144;

    // Frozen pre-rename format label: never change it.
    public const string ProtectionAuthority = "fabricators.audit";

    public static SecretProtectionScope FieldScope(
        string partition,
        string entityType,
        string name
    ) => new(ProtectionAuthority, ["field", partition, entityType, name]);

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

    public static ImmutableArray<AuditPayloadField> FromChanges(
        IEnumerable<AuditFieldChange> changes
    ) =>
        [
            .. changes.Select(change => new AuditPayloadField(
                change.Name,
                change.Capture,
                change.OldValue,
                change.NewValue
            )),
        ];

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
