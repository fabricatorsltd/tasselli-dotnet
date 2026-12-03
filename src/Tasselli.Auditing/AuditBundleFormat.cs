using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>What an export bundle states about itself.</summary>
public sealed record AuditBundleManifest(
    string ChainId,
    AuditStream Stream,
    long FromSequence,
    long ToSequence,
    ImmutableArray<AuditPublicKey> PublicKeys
)
{
    /// <summary>The retirement the exported chain starts after, from the optional "origin" member.</summary>
    public AuditRetirement? Origin { get; init; }

    public override string ToString() => "[audit bundle manifest]";
}

/// <summary>
/// JSON Lines bundle (format 1). Each sealed position is an "entry" line
/// ({"type":"entry","content":{...}}, plus "revealed" with decrypted
/// protected values when requested) followed by its "seal" line; then one
/// "checkpoint" line per checkpoint in the range; last the "manifest" line.
/// The content object carries every hashed column exactly as stored. The
/// manifest of a retired chain carries its retirement as "origin"; readers
/// that predate it ignore the member.
/// </summary>
public static class AuditBundleFormat
{
    public const int FormatVersion = 1;

    // Entries hold up to 256 KiB payloads; a line is never longer than this.
    private const int MaximumLineBytes = 4 * 1024 * 1024;

    public static void WriteEntry(
        Utf8JsonWriter writer,
        JsonElement content,
        JsonElement? revealed
    )
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStartObject();
        writer.WriteString("type", "entry");
        writer.WritePropertyName("content");
        content.WriteTo(writer);
        if (revealed is { } values)
        {
            writer.WritePropertyName("revealed");
            values.WriteTo(writer);
        }
        writer.WriteEndObject();
    }

    public static void WriteSeal(Utf8JsonWriter writer, AuditSeal seal)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(seal);
        writer.WriteStartObject();
        writer.WriteString("type", "seal");
        writer.WriteString("entryId", seal.EntryId.ToString("D"));
        writer.WriteString("chainId", seal.ChainId);
        writer.WriteNumber("sequence", seal.Sequence);
        writer.WriteString("previousHash", seal.PreviousHash);
        writer.WriteString("contentHash", seal.ContentHash);
        writer.WriteString("chainHash", seal.ChainHash);
        writer.WriteNumber("status", (int)seal.Status);
        writer.WriteNumber("sealedUtcTicks", seal.SealedUtcTicks);
        writer.WriteEndObject();
    }

    public static void WriteCheckpoint(
        Utf8JsonWriter writer,
        AuditCheckpoint checkpoint
    )
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(checkpoint);
        writer.WriteStartObject();
        writer.WriteString("type", "checkpoint");
        writer.WriteString("id", checkpoint.Id.ToString("D"));
        writer.WriteString("chainId", checkpoint.ChainId);
        writer.WriteNumber("sequence", checkpoint.Sequence);
        writer.WriteString("chainHash", checkpoint.ChainHash);
        writer.WriteNumber("createdUtcTicks", checkpoint.CreatedUtcTicks);
        writer.WriteString("keyId", checkpoint.KeyId);
        writer.WriteString("algorithm", checkpoint.Algorithm);
        writer.WriteString("signature", checkpoint.Signature);
        writer.WriteString("externalReceipt", checkpoint.ExternalReceipt);
        writer.WriteEndObject();
    }

    /// <summary>Writes the retirement as a JSON object (the manifest's "origin").</summary>
    public static void WriteRetirement(
        Utf8JsonWriter writer,
        AuditRetirement retirement
    )
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(retirement);
        writer.WriteStartObject();
        writer.WriteString("id", retirement.Id.ToString("D"));
        writer.WriteString("chainId", retirement.ChainId);
        writer.WriteNumber("throughSequence", retirement.ThroughSequence);
        writer.WriteString("throughChainHash", retirement.ThroughChainHash);
        writer.WriteString(
            "checkpointId",
            retirement.CheckpointId.ToString("D")
        );
        writer.WriteNumber(
            "checkpointCreatedUtcTicks",
            retirement.CheckpointCreatedUtcTicks
        );
        writer.WriteNumber("retiredUtcTicks", retirement.RetiredUtcTicks);
        writer.WriteString(
            "accessEventId",
            retirement.AccessEventId.ToString("D")
        );
        writer.WriteNumber("entriesRetired", retirement.EntriesRetired);
        writer.WriteString("keyId", retirement.KeyId);
        writer.WriteString("algorithm", retirement.Algorithm);
        writer.WriteString("signature", retirement.Signature);
        writer.WriteString("externalReceipt", retirement.ExternalReceipt);
        writer.WriteEndObject();
    }

    public static AuditRetirement ReadRetirement(JsonElement value) =>
        new(
            Guid.Parse(value.GetProperty("id").GetString()!),
            value.GetProperty("chainId").GetString()!,
            value.GetProperty("throughSequence").GetInt64(),
            value.GetProperty("throughChainHash").GetString()!,
            Guid.Parse(value.GetProperty("checkpointId").GetString()!),
            value.GetProperty("checkpointCreatedUtcTicks").GetInt64(),
            value.GetProperty("retiredUtcTicks").GetInt64(),
            Guid.Parse(value.GetProperty("accessEventId").GetString()!),
            value.GetProperty("entriesRetired").GetInt64(),
            value.GetProperty("keyId").GetString()!,
            value.GetProperty("algorithm").GetString()!,
            value.GetProperty("signature").GetString()!
        )
        {
            ExternalReceipt = value.GetProperty("externalReceipt").GetString(),
        };

    public static AuditSeal ReadSeal(JsonElement line) =>
        new(
            Guid.Parse(line.GetProperty("entryId").GetString()!),
            line.GetProperty("chainId").GetString()!,
            line.GetProperty("sequence").GetInt64(),
            line.GetProperty("previousHash").GetString()!,
            line.GetProperty("contentHash").GetString()!,
            line.GetProperty("chainHash").GetString()!,
            (AuditSealStatus)line.GetProperty("status").GetInt32(),
            line.GetProperty("sealedUtcTicks").GetInt64()
        );

    public static AuditCheckpoint ReadCheckpoint(JsonElement line) =>
        new(
            Guid.Parse(line.GetProperty("id").GetString()!),
            line.GetProperty("chainId").GetString()!,
            line.GetProperty("sequence").GetInt64(),
            line.GetProperty("chainHash").GetString()!,
            line.GetProperty("createdUtcTicks").GetInt64(),
            line.GetProperty("keyId").GetString()!,
            line.GetProperty("algorithm").GetString()!,
            line.GetProperty("signature").GetString()!
        )
        {
            ExternalReceipt = line.GetProperty("externalReceipt").GetString(),
        };

    public static AuditBundleManifest ReadManifest(JsonElement line)
    {
        string chainId = line.GetProperty("chainId").GetString()!;
        if (!AuditChains.TryParse(chainId, out AuditStream stream, out _))
        {
            throw new InvalidDataException("Invalid chain id in manifest.");
        }
        return new AuditBundleManifest(
            chainId,
            stream,
            line.GetProperty("fromSequence").GetInt64(),
            line.GetProperty("toSequence").GetInt64(),
            [
                .. line.GetProperty("publicKeys")
                    .EnumerateArray()
                    .Select(key => new AuditPublicKey(
                        key.GetProperty("keyId").GetString()!,
                        key.GetProperty("algorithm").GetString()!,
                        key.GetProperty("publicKey").GetString()!
                    )),
            ]
        )
        {
            Origin =
                line.TryGetProperty("origin", out JsonElement origin)
                && origin.ValueKind == JsonValueKind.Object
                    ? ReadRetirement(origin)
                    : null,
        };
    }

    /// <summary>Reads one JSON value per line; blank lines are skipped.</summary>
    public static async IAsyncEnumerable<JsonElement> ReadLinesAsync(
        Stream stream,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        using var reader = new StreamReader(
            stream,
            new UTF8Encoding(false, true),
            false,
            64 * 1024,
            leaveOpen: true
        );
        while (await reader.ReadLineAsync(cancellationToken) is { } line)
        {
            if (line.Length == 0)
            {
                continue;
            }
            if (line.Length > MaximumLineBytes)
            {
                throw new InvalidDataException("Bundle line too long.");
            }
            using var document = JsonDocument.Parse(line);
            yield return document.RootElement.Clone();
        }
    }
}
