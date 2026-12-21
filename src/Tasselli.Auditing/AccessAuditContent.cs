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

    /// <summary>Conditional access events: the access detail row; null for every other event, whose hash and JSON then stay as before.</summary>
    public AccessPolicyDetails? Access { get; init; }

    /// <summary>
    /// SHA-256(prefix "access" || uuid Id || string ChainId || int64
    /// OccurredUtcTicks || string AuthorityHash || string AccountKey ||
    /// string EventCode || string ActorKey || nullable uuid SessionId ||
    /// nullable raw Commitment || nullable raw Inspection digest, then
    /// 0x01 and the raw Action digest only when set, then 0x02 and the raw
    /// Access digest only when set). Column values are strings, so a value
    /// edited by hand still hashes; only the commitment is a raw hash.
    /// </summary>
    public string ComputeHash()
    {
        using var hasher = new AuditCanonicalHasher(
            "access",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Uuid(Id);
        hasher.Text(ChainId);
        hasher.Number64(OccurredUtcTicks);
        hasher.Text(AuthorityHash);
        hasher.Text(AccountKey);
        hasher.Text(EventCode);
        hasher.Text(ActorKey);
        hasher.NullableUuid(SessionId);
        hasher.NullableHash(Commitment);
        hasher.NullableHash(Inspection?.Digest());
        // Appended only when present, so every older hash stays valid. The
        // action digest starts with 0x01 and the access digest with 0x02, so
        // neither reads as the other.
        if (Action is { } action)
        {
            hasher.NullableHash(action.Digest());
        }
        if (Access is { } access)
        {
            hasher.TaggedHash(0x02, access.Digest(Id));
        }
        return hasher.Sha256();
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
            if (Access is { } access)
            {
                writer.WritePropertyName("access");
                access.Write(writer);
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
            Access =
                content.TryGetProperty("access", out JsonElement access)
                && access.ValueKind == JsonValueKind.Object
                    ? AccessPolicyDetails.Read(access)
                    : null,
        };

    public override string ToString() => "[access audit content]";
}

/// <summary>
/// The access detail of a conditional access event, committed into the
/// event's content hash through Digest. Values are codes, ids, counts and
/// UTC ticks; client data (addresses and their partitions) never enters it.
/// Kind is one of evaluated, refused-hour, zone-changed, rule-changed,
/// block-added, block-removed, standing-snapshot, remembered-issued,
/// remembered-used, remembered-rejected and remembered-revoked. Change is the
/// canonical (RFC 8785) JSON of a change event: old and new values, author,
/// previous hash. The positional fields are fixed, because the digest of every
/// sealed row depends on them: a field added later is an init-only property,
/// appended to Digest with its own tag byte and written to the JSON only when
/// set, as the Action and Inspection tails of the content hash are, so every
/// sealed digest stays valid and two later fields never collide.
/// </summary>
public sealed record AccessPolicyDetails(
    string Kind,
    string? Point,
    string? Outcome,
    string? Reason,
    string? RuleId,
    string? ZoneId,
    string? TenantId,
    string? BlockId,
    string? Country,
    long? HourStartUtcTicks,
    long? HourEndUtcTicks,
    long? HitCount,
    long? OverflowCount,
    string? Change
)
{
    /// <summary>
    /// SHA-256(prefix "access-detail" || uuid auditId || string Kind ||
    /// string Point || string Outcome || string Reason || string RuleId ||
    /// string ZoneId || string TenantId || string BlockId || string Country
    /// || nullable int64 HourStartUtcTicks || nullable int64
    /// HourEndUtcTicks || nullable int64 HitCount || nullable int64
    /// OverflowCount || string Change, then each later field only when
    /// set), lowercase hex. Change is hashed as stored, which is its
    /// canonical form.
    /// </summary>
    public string Digest(Guid auditId)
    {
        using var hasher = new AuditCanonicalHasher(
            "access-detail",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Uuid(auditId);
        hasher.Text(Kind);
        hasher.Text(Point);
        hasher.Text(Outcome);
        hasher.Text(Reason);
        hasher.Text(RuleId);
        hasher.Text(ZoneId);
        hasher.Text(TenantId);
        hasher.Text(BlockId);
        hasher.Text(Country);
        hasher.NullableNumber64(HourStartUtcTicks);
        hasher.NullableNumber64(HourEndUtcTicks);
        hasher.NullableNumber64(HitCount);
        hasher.NullableNumber64(OverflowCount);
        hasher.Text(Change);
        // A later field is appended here, and only when set.
        return hasher.Sha256();
    }

    /// <summary>Writes the detail as a JSON object; Change stays a string, so its exact text round-trips.</summary>
    public void Write(Utf8JsonWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStartObject();
        writer.WriteString("kind", Kind);
        writer.WriteString("point", Point);
        writer.WriteString("outcome", Outcome);
        writer.WriteString("reason", Reason);
        writer.WriteString("ruleId", RuleId);
        writer.WriteString("zoneId", ZoneId);
        writer.WriteString("tenantId", TenantId);
        writer.WriteString("blockId", BlockId);
        writer.WriteString("country", Country);
        WriteNumber(writer, "hourStartUtcTicks", HourStartUtcTicks);
        WriteNumber(writer, "hourEndUtcTicks", HourEndUtcTicks);
        WriteNumber(writer, "hitCount", HitCount);
        WriteNumber(writer, "overflowCount", OverflowCount);
        writer.WriteString("change", Change);
        writer.WriteEndObject();
    }

    /// <summary>Reads the detail from the JSON object Write produced.</summary>
    public static AccessPolicyDetails Read(JsonElement value) =>
        new(
            value.GetProperty("kind").GetString()!,
            value.GetProperty("point").GetString(),
            value.GetProperty("outcome").GetString(),
            value.GetProperty("reason").GetString(),
            value.GetProperty("ruleId").GetString(),
            value.GetProperty("zoneId").GetString(),
            value.GetProperty("tenantId").GetString(),
            value.GetProperty("blockId").GetString(),
            value.GetProperty("country").GetString(),
            ReadNumber(value, "hourStartUtcTicks"),
            ReadNumber(value, "hourEndUtcTicks"),
            ReadNumber(value, "hitCount"),
            ReadNumber(value, "overflowCount"),
            value.GetProperty("change").GetString()
        );

    public override string ToString() => "[access policy details]";

    private static void WriteNumber(
        Utf8JsonWriter writer,
        string name,
        long? value
    )
    {
        if (value is { } present)
        {
            writer.WriteNumber(name, present);
        }
        else
        {
            writer.WriteNull(name);
        }
    }

    private static long? ReadNumber(JsonElement value, string name) =>
        value.GetProperty(name) is { ValueKind: JsonValueKind.Null }
            ? null
            : value.GetProperty(name).GetInt64();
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
    public string Digest()
    {
        using var hasher = new AuditCanonicalHasher(
            "access-action",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Text(Action);
        hasher.Text(ResourceKind);
        hasher.Text(TargetDigests);
        hasher.Text(RequestDigest);
        hasher.Text(StateDigest);
        hasher.Text(OperationDigest);
        hasher.Text(Method);
        return hasher.Sha256();
    }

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
        using var hasher = new AuditCanonicalHasher(
            "access-inspection",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Text(ChainId);
        hasher.Number64(FromSequence);
        hasher.Number64(ToSequence);
        hasher.Text(Format);
        hasher.Number32(IncludesProtectedValues ? 1 : 0);
        hasher.Text(PerformedByKey);
        hasher.Text(OnBehalfOfKey);
        if (Database is { } database)
        {
            hasher.Number32(database);
        }
        return hasher.Sha256();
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
