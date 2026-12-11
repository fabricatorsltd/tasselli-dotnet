using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>
/// The hashed columns of one access event: the authentication_audit row,
/// its chain id, session id and the client-context commitment. Client data
/// itself is never hashed, so the event stays verifiable after its context
/// row is pruned or erased.
/// </summary>
public sealed record AccessAuditContent(
    Guid Id,
    string ChainId,
    long OccurredUtcTicks,
    string AuthorityHash,
    string? AccountKey,
    string EventCode,
    string? ActorKey,
    Guid? SessionId,
    string? Commitment
)
{
    /// <summary>Audit.Exported and Audit.Verified events: what was inspected, by whom.</summary>
    public AccessInspectionDetails? Inspection { get; init; }

    /// <summary>Action confirmation events: what was confirmed or consumed; null for every other event, whose hash and JSON then stay as before.</summary>
    public AccessActionDetails? Action { get; init; }

    /// <summary>
    /// SHA-256(prefix "access" || uuid Id || string ChainId || int64
    /// OccurredUtcTicks || string AuthorityHash || string AccountKey ||
    /// string EventCode || string ActorKey || nullable uuid SessionId ||
    /// nullable raw Commitment || nullable raw Inspection digest, then
    /// 0x01 and the raw Action digest only when set). Column values are
    /// strings, so a value edited by hand still hashes; only the commitment
    /// is a raw hash.
    /// </summary>
    public string ComputeHash()
    {
        AuditCanonicalWriter writer = new AuditCanonicalWriter("access")
            .Uuid(Id)
            .Text(ChainId)
            .Number64(OccurredUtcTicks)
            .Text(AuthorityHash)
            .Text(AccountKey)
            .Text(EventCode)
            .Text(ActorKey)
            .NullableUuid(SessionId);
        writer.NullableHash(Commitment).NullableHash(Inspection?.Digest());
        // Appended only when present, so every older hash stays valid.
        return (
            Action is { } action ? writer.NullableHash(action.Digest()) : writer
        ).Sha256();
    }

    /// <summary>The export form: every hashed column, plus the stored hash.</summary>
    public JsonElement ToJson(string? storedContentHash)
    {
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("id", Id.ToString("D"));
            writer.WriteString("chainId", ChainId);
            writer.WriteNumber("occurredUtcTicks", OccurredUtcTicks);
            writer.WriteString("authorityHash", AuthorityHash);
            writer.WriteString("accountKey", AccountKey);
            writer.WriteString("eventCode", EventCode);
            writer.WriteString("actorKey", ActorKey);
            if (SessionId is { } session)
            {
                writer.WriteString("sessionId", session.ToString("D"));
            }
            else
            {
                writer.WriteNull("sessionId");
            }
            writer.WriteString("commitment", Commitment);
            if (Inspection is { } inspection)
            {
                writer.WritePropertyName("inspection");
                inspection.Write(writer);
            }
            else
            {
                writer.WriteNull("inspection");
            }
            if (Action is { } action)
            {
                writer.WritePropertyName("action");
                action.Write(writer);
            }
            writer.WriteString("contentHash", storedContentHash);
            writer.WriteEndObject();
        }
        using var document = JsonDocument.Parse(buffer.WrittenMemory);
        return document.RootElement.Clone();
    }

    public static AccessAuditContent FromJson(JsonElement content) =>
        new(
            Guid.Parse(
                content.GetProperty("id").GetString()!,
                CultureInfo.InvariantCulture
            ),
            content.GetProperty("chainId").GetString()!,
            content.GetProperty("occurredUtcTicks").GetInt64(),
            content.GetProperty("authorityHash").GetString()!,
            content.GetProperty("accountKey").GetString(),
            content.GetProperty("eventCode").GetString()!,
            content.GetProperty("actorKey").GetString(),
            content.GetProperty("sessionId").GetString() is { } session
                ? Guid.Parse(session, CultureInfo.InvariantCulture)
                : null,
            content.GetProperty("commitment").GetString()
        )
        {
            Inspection =
                content.TryGetProperty("inspection", out JsonElement inspection)
                && inspection.ValueKind == JsonValueKind.Object
                    ? AccessInspectionDetails.Read(inspection)
                    : null,
            Action =
                content.TryGetProperty("action", out JsonElement action)
                && action.ValueKind == JsonValueKind.Object
                    ? AccessActionDetails.Read(action)
                    : null,
        };

    public override string ToString() => "[access audit content]";
}

/// <summary>
/// What an action confirmation event confirmed, committed into the event's
/// content hash through Digest. Every value is a code or a lowercase hex
/// digest; no resource name or id is kept.
/// </summary>
public sealed record AccessActionDetails(
    string Action,
    string? ResourceKind,
    string? TargetDigests,
    string RequestDigest,
    string StateDigest,
    string? OperationDigest,
    string? Method
)
{
    /// <summary>
    /// SHA-256(prefix "access-action" || string Action || string
    /// ResourceKind || string TargetDigests || string RequestDigest ||
    /// string StateDigest || string OperationDigest || string Method),
    /// lowercase hex.
    /// </summary>
    public string Digest() =>
        new AuditCanonicalWriter("access-action")
            .Text(Action)
            .Text(ResourceKind)
            .Text(TargetDigests)
            .Text(RequestDigest)
            .Text(StateDigest)
            .Text(OperationDigest)
            .Text(Method)
            .Sha256();

    /// <summary>Writes the details as a JSON object.</summary>
    public void Write(Utf8JsonWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStartObject();
        writer.WriteString("action", Action);
        writer.WriteString("resourceKind", ResourceKind);
        writer.WriteString("targetDigests", TargetDigests);
        writer.WriteString("requestDigest", RequestDigest);
        writer.WriteString("stateDigest", StateDigest);
        writer.WriteString("operationDigest", OperationDigest);
        writer.WriteString("method", Method);
        writer.WriteEndObject();
    }

    /// <summary>Reads the details from the JSON object Write produced.</summary>
    public static AccessActionDetails Read(JsonElement value) =>
        new(
            value.GetProperty("action").GetString()!,
            value.GetProperty("resourceKind").GetString(),
            value.GetProperty("targetDigests").GetString(),
            value.GetProperty("requestDigest").GetString()!,
            value.GetProperty("stateDigest").GetString()!,
            value.GetProperty("operationDigest").GetString(),
            value.GetProperty("method").GetString()
        );

    public override string ToString() => "[access action details]";
}

/// <summary>
/// What an inspection event inspected and who did it, committed into the
/// event's content hash through Digest.
/// </summary>
public sealed record AccessInspectionDetails(
    string ChainId,
    long FromSequence,
    long ToSequence,
    string? Format,
    bool IncludesProtectedValues,
    string? PerformedByKey,
    string? OnBehalfOfKey
)
{
    /// <summary>
    /// The tenant database index of a legacy chain read by naming it; null
    /// for every other inspection, whose digest and JSON then stay as before.
    /// </summary>
    public short? Database { get; init; }

    /// <summary>
    /// SHA-256(prefix "access-inspection" || string ChainId || int64 From ||
    /// int64 To || string Format || int32 IncludesProtectedValues (0 or 1)
    /// || string PerformedByKey || string OnBehalfOfKey, then int32 Database
    /// only when set), lowercase hex.
    /// </summary>
    public string Digest()
    {
        AuditCanonicalWriter writer = new AuditCanonicalWriter(
            "access-inspection"
        )
            .Text(ChainId)
            .Number64(FromSequence)
            .Number64(ToSequence)
            .Text(Format)
            .Number32(IncludesProtectedValues ? 1 : 0)
            .Text(PerformedByKey)
            .Text(OnBehalfOfKey);
        return (
            Database is { } database ? writer.Number32(database) : writer
        ).Sha256();
    }

    public void Write(Utf8JsonWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStartObject();
        writer.WriteString("chainId", ChainId);
        writer.WriteNumber("fromSequence", FromSequence);
        writer.WriteNumber("toSequence", ToSequence);
        writer.WriteString("format", Format);
        writer.WriteBoolean("includesProtectedValues", IncludesProtectedValues);
        writer.WriteString("performedByKey", PerformedByKey);
        writer.WriteString("onBehalfOfKey", OnBehalfOfKey);
        if (Database is { } database)
        {
            writer.WriteNumber("database", database);
        }
        writer.WriteEndObject();
    }

    public static AccessInspectionDetails Read(JsonElement value) =>
        new(
            value.GetProperty("chainId").GetString()!,
            value.GetProperty("fromSequence").GetInt64(),
            value.GetProperty("toSequence").GetInt64(),
            value.GetProperty("format").GetString(),
            value.GetProperty("includesProtectedValues").GetBoolean(),
            value.GetProperty("performedByKey").GetString(),
            value.GetProperty("onBehalfOfKey").GetString()
        )
        {
            Database = value.TryGetProperty(
                "database",
                out JsonElement database
            )
                ? database.GetInt16()
                : null,
        };

    public override string ToString() => "[access inspection details]";
}

/// <summary>Content hasher of the Access stream.</summary>
public sealed class AccessAuditContentHasher : IAuditContentHasher
{
    public AuditStream Stream => AuditStream.Access;

    public string Compute(JsonElement content) =>
        AccessAuditContent.FromJson(content).ComputeHash();
}
