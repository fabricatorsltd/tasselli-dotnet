using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>Recomputes a stream's content hash from exported content (offline verification).</summary>
public interface IAuditContentHasher
{
    AuditStream Stream { get; }

    string Compute(JsonElement content);
}

/// <summary>The hashed columns of one operation entry, in canonical order.</summary>
public sealed record AuditRecordContent(
    Guid Id,
    string ChainId,
    long RecordedUtcTicks,
    int Stream,
    int Action,
    string EntityType,
    string EntityKey,
    string PerformedByKey,
    int ActorKind,
    string? OnBehalfOfKey,
    Guid? SessionId,
    string? DisplayName,
    string? ReasonCode,
    string? ReasonText,
    string? Authority,
    string? CorrelationId,
    Guid TransactionId,
    Guid? TargetEntryId,
    int PayloadVersion,
    string Payload
)
{
    /// <summary>Payload format of an entry whose fields carry no hint.</summary>
    public const int CurrentPayloadVersion = 1;

    /// <summary>Payload format of an entry with at least one hinted field (format, labels, reference).</summary>
    public const int HintedPayloadVersion = 2;

    /// <summary>ContentHash = SHA-256(prefix "entry" || the fields in declaration order).</summary>
    public string ComputeHash()
    {
        using var hasher = new AuditCanonicalHasher(
            "entry",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Uuid(Id);
        hasher.Text(ChainId);
        hasher.Number64(RecordedUtcTicks);
        hasher.Number32(Stream);
        hasher.Number32(Action);
        hasher.Text(EntityType);
        hasher.Text(EntityKey);
        hasher.Text(PerformedByKey);
        hasher.Number32(ActorKind);
        hasher.Text(OnBehalfOfKey);
        hasher.NullableUuid(SessionId);
        hasher.Text(DisplayName);
        hasher.Text(ReasonCode);
        hasher.Text(ReasonText);
        hasher.Text(Authority);
        hasher.Text(CorrelationId);
        hasher.Uuid(TransactionId);
        hasher.NullableUuid(TargetEntryId);
        hasher.Number32(PayloadVersion);
        hasher.Text(Payload);
        return hasher.Sha256();
    }

    /// <summary>The export form: every hashed column, plus the stored hash.</summary>
    public JsonElement ToJson(string storedContentHash)
    {
        var buffer = new ArrayBufferWriter<byte>(512 + Payload.Length);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("id", Id.ToString("D"));
            writer.WriteString("chainId", ChainId);
            writer.WriteNumber("recordedUtcTicks", RecordedUtcTicks);
            writer.WriteNumber("stream", Stream);
            writer.WriteNumber("action", Action);
            writer.WriteString("entityType", EntityType);
            writer.WriteString("entityKey", EntityKey);
            writer.WriteString("performedByKey", PerformedByKey);
            writer.WriteNumber("actorKind", ActorKind);
            writer.WriteString("onBehalfOfKey", OnBehalfOfKey);
            WriteGuid(writer, "sessionId", SessionId);
            writer.WriteString("displayName", DisplayName);
            writer.WriteString("reasonCode", ReasonCode);
            writer.WriteString("reasonText", ReasonText);
            writer.WriteString("authority", Authority);
            writer.WriteString("correlationId", CorrelationId);
            writer.WriteString("transactionId", TransactionId.ToString("D"));
            WriteGuid(writer, "targetEntryId", TargetEntryId);
            writer.WriteNumber("payloadVersion", PayloadVersion);
            writer.WriteString("payload", Payload);
            writer.WriteString("contentHash", storedContentHash);
            writer.WriteEndObject();
        }
        using var document = JsonDocument.Parse(buffer.WrittenMemory);
        return document.RootElement.Clone();
    }

    public static AuditRecordContent FromJson(JsonElement content) =>
        new(
            System.Guid.Parse(content.GetProperty("id").GetString()!),
            Text(content, "chainId")!,
            content.GetProperty("recordedUtcTicks").GetInt64(),
            content.GetProperty("stream").GetInt32(),
            content.GetProperty("action").GetInt32(),
            Text(content, "entityType")!,
            Text(content, "entityKey")!,
            Text(content, "performedByKey")!,
            content.GetProperty("actorKind").GetInt32(),
            Text(content, "onBehalfOfKey"),
            OptionalGuid(content, "sessionId"),
            Text(content, "displayName"),
            Text(content, "reasonCode"),
            Text(content, "reasonText"),
            Text(content, "authority"),
            Text(content, "correlationId"),
            System.Guid.Parse(
                content.GetProperty("transactionId").GetString()!
            ),
            OptionalGuid(content, "targetEntryId"),
            content.GetProperty("payloadVersion").GetInt32(),
            Text(content, "payload")!
        );

    public override string ToString() => "[audit record content]";

    private static void WriteGuid(
        Utf8JsonWriter writer,
        string name,
        Guid? value
    )
    {
        if (value is { } present)
        {
            writer.WriteString(name, present.ToString("D"));
        }
        else
        {
            writer.WriteNull(name);
        }
    }

    private static string? Text(JsonElement content, string name) =>
        content.GetProperty(name).GetString();

    private static Guid? OptionalGuid(JsonElement content, string name) =>
        content.GetProperty(name).GetString() is { } text
            ? System.Guid.Parse(text, CultureInfo.InvariantCulture)
            : null;
}

/// <summary>Content hasher of the Records stream.</summary>
public sealed class AuditRecordContentHasher : IAuditContentHasher
{
    public AuditStream Stream => AuditStream.Records;

    public string Compute(JsonElement content) =>
        AuditRecordContent.FromJson(content).ComputeHash();
}
