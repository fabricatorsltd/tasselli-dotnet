using System.Text.Json;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

// What of an export line the chain and its signatures cover. The writer adds
// nothing else, so anything else was put there afterwards.
internal static class AuditBundleCover
{
    private static readonly string[] EntryMembers =
    [
        "type",
        "content",
        "revealed",
    ];

    private static readonly string[] SealMembers =
    [
        "type",
        "entryId",
        "chainId",
        "sequence",
        "previousHash",
        "contentHash",
        "chainHash",
        "status",
        "sealedUtcTicks",
    ];

    private static readonly string[] CheckpointMembers =
    [
        "type",
        "id",
        "chainId",
        "sequence",
        "chainHash",
        "createdUtcTicks",
        "keyId",
        "algorithm",
        "signature",
        "externalReceipt",
    ];

    public static bool Seal(JsonElement line) => Only(line, SealMembers);

    // The verifier reads the checkpoints of the chain from the one before the
    // range to its end, and the one at the origin.
    public static bool Checkpoint(
        JsonElement line,
        AuditCheckpoint checkpoint,
        AuditBundleManifest manifest
    ) =>
        Only(line, CheckpointMembers)
        && checkpoint.ChainId == manifest.ChainId
        && (
            checkpoint.Sequence >= manifest.FromSequence - 1
                && checkpoint.Sequence <= manifest.ToSequence
            || checkpoint.Sequence == manifest.Origin?.ThroughSequence
        );

    // The content hash is computed from the values that are read, so a member
    // nobody reads, a second one of the same name or a value read as another
    // leaves it unchanged. The content of a stream with its own hasher is not
    // known here.
    public static bool Entry(JsonElement line, AuditStream stream)
    {
        JsonElement content = line.GetProperty("content");
        string? stored =
            content.TryGetProperty("contentHash", out JsonElement hash)
            && hash.ValueKind == JsonValueKind.String
                ? hash.GetString()
                : null;
        JsonElement? read = stream switch
        {
            AuditStream.Records => AuditRecordContent
                .FromJson(content)
                .ToJson(stored!),
            AuditStream.Access => AccessAuditContent
                .FromJson(content)
                .ToJson(stored),
            _ => null,
        };
        return Only(line, EntryMembers)
            && (read is not { } known || Within(content, known))
            && (
                !line.TryGetProperty("revealed", out JsonElement revealed)
                || stream == AuditStream.Records && Reveals(revealed, content)
            );
    }

    // What an entry line shows decrypted, the old and the new value of a field
    // apart. Never throws: an entry of another shape is reported by Entry.
    public static long RevealedValues(JsonElement line) =>
        line.TryGetProperty("revealed", out JsonElement revealed)
        && revealed.ValueKind == JsonValueKind.Object
            ? revealed
                .EnumerateObject()
                .Where(field => field.Value.ValueKind == JsonValueKind.Object)
                .Sum(field => field.Value.EnumerateObject().LongCount())
            : 0;

    private static bool Only(JsonElement line, string[] members)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return line.EnumerateObject()
            .All(member =>
                members.Contains(member.Name) && seen.Add(member.Name)
            );
    }

    // Every member of given exists in known with the same value; one that is
    // missing from an older export is read as null and hashed so.
    private static bool Within(JsonElement given, JsonElement known)
    {
        if (
            given.ValueKind != JsonValueKind.Object
            || known.ValueKind != JsonValueKind.Object
        )
        {
            return JsonElement.DeepEquals(given, known);
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return given
            .EnumerateObject()
            .All(member =>
                seen.Add(member.Name)
                && known.TryGetProperty(member.Name, out JsonElement value)
                && Within(member.Value, value)
            );
    }

    // The payload holds the ciphertext, so a revealed value itself cannot be
    // checked without the key that decrypts it; that it stands for a side of
    // a Protected field of this entry can. Two fields may have one name.
    private static bool Reveals(JsonElement revealed, JsonElement content)
    {
        if (revealed.ValueKind != JsonValueKind.Object)
        {
            return false;
        }
        var names = new HashSet<string>(StringComparer.Ordinal);
        var sides = new List<(string Name, string Side)>();
        using var payload = JsonDocument.Parse(
            content.GetProperty("payload").GetString()!
        );
        foreach (JsonElement field in payload.RootElement.EnumerateArray())
        {
            if (
                !field.TryGetProperty("capture", out JsonElement capture)
                || capture.GetString() != "protected"
            )
            {
                continue;
            }
            string name = field.GetProperty("name").GetString()!;
            names.Add(name);
            foreach (string side in new[] { "old", "new" })
            {
                if (
                    field.TryGetProperty(side, out JsonElement value)
                    && value.ValueKind == JsonValueKind.String
                )
                {
                    sides.Add((name, side));
                }
            }
        }
        return revealed
            .EnumerateObject()
            .All(field =>
                names.Contains(field.Name)
                && field.Value.ValueKind == JsonValueKind.Object
                && field
                    .Value.EnumerateObject()
                    .All(side => sides.Remove((field.Name, side.Name)))
            );
    }
}
